package main

// fwdash keeps its own copy of the OPNsense configuration every time it
// changes, with passwords, keys and certificates replaced by a short
// fingerprint, so any two dates can be compared (OPNsense itself only keeps
// the last few dozen backups). The comparison is structural: it names the
// section, the item (a rule, user, peer, ...) and the field that changed.
// When a change touches an important section, a "config_drift" notification
// says what changed.

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

const snapSchema = `CREATE TABLE IF NOT EXISTS config_snaps(ts INTEGER PRIMARY KEY, who TEXT, note TEXT, size INTEGER);`

const (
	snapKeep = 400 * 24 * time.Hour
	snapMax  = 500
)

// GetRaw returns the body of a GET request, at most max bytes.
func (o *OPN) GetRaw(ctx context.Context, path string, max int64) ([]byte, error) {
	resp, err := o.do(ctx, o.hc, "GET", path, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err == nil && int64(len(b)) > max {
		err = fmt.Errorf("%s: larger than %d bytes", path, max)
	}
	return b, err
}

func (a *App) snapDir() string { return filepath.Join(a.dataDir, "configs") }

func (a *App) snapPath(ts int64) string {
	return filepath.Join(a.snapDir(), strconv.FormatInt(ts, 10)+".xml.gz")
}

// snapSalt keeps the secret fingerprints from being guessed by trying values.
func (a *App) snapSalt() (string, error) {
	if s := a.st.Setting("snapSalt"); s != "" {
		return s, nil
	}
	b := make([]byte, 16)
	rand.Read(b)
	s := hex.EncodeToString(b)
	if err := a.st.SetSetting("snapSalt", s); err != nil {
		// with a salt that is not kept, the next copy would show every secret as changed
		return "", fmt.Errorf("saving the fingerprint salt: %w", err)
	}
	return s, nil
}

// redactConfig replaces the value of every secret-looking tag with a
// fingerprint, so a changed password shows up as changed without being stored.
func redactConfig(b []byte, salt string) []byte {
	var out bytes.Buffer
	out.Grow(len(b))
	pos := 0
	for _, m := range secretTag.FindAllSubmatchIndex(b, -1) {
		start, end := m[0], m[1]
		if start < pos || bytes.HasSuffix(b[start:end], []byte("/>")) {
			continue
		}
		name := string(b[m[2]:m[3]])
		closeAt := bytes.Index(b[end:], []byte("</"+name+">"))
		if closeAt < 0 {
			continue
		}
		val := b[end : end+closeAt]
		v := bytes.TrimSpace(val)
		cdata := bytes.HasPrefix(v, []byte("<![CDATA[")) && bytes.HasSuffix(v, []byte("]]>"))
		if len(v) == 0 || !cdata && bytes.IndexByte(val, '<') >= 0 {
			continue // empty, or a container
		}
		sum := sha256.Sum256(append([]byte(salt), val...))
		out.Write(b[pos:end])
		out.WriteString(hidden + " #" + hex.EncodeToString(sum[:3]))
		pos = end + closeAt
	}
	out.Write(b[pos:])
	return redactPairs(out.Bytes(), salt)
}

func readSnap(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(zr, 64<<20))
}

// loadSnap reads a stored copy and hides, once more, secrets kept as a
// property/value pair: copies saved before fwdash knew about those still hold
// them (resealSnaps cleans the files too).
func (a *App) loadSnap(ts int64) ([]byte, error) {
	b, err := readSnap(a.snapPath(ts))
	if err != nil {
		return nil, err
	}
	salt, err := a.snapSalt()
	if err != nil {
		return nil, err
	}
	return redactPairs(b, salt), nil
}

// sealRule names the rule redactPairs follows; when it hides more, the number
// goes up and resealSnaps cleans the stored copies once more.
// 1: secret names only, 2: everything not known to be harmless.
const sealRule = "2"

// resealSnaps rewrites, once per sealRule, the stored copies saved under an
// older rule, so no secret stays on disk.
func (a *App) resealSnaps() {
	if a.st.Setting("snapsResealed") == sealRule {
		return
	}
	salt, err := a.snapSalt()
	if err != nil {
		log.Printf("config copies: %v", err)
		return
	}
	files, _ := filepath.Glob(filepath.Join(a.snapDir(), "*.xml.gz"))
	fixed := 0
	for _, f := range files {
		b, err := readSnap(f)
		if err != nil {
			continue
		}
		nb := redactPairs(b, salt)
		if bytes.Equal(b, nb) {
			continue
		}
		if err := writeSnapFile(f, nb); err != nil {
			log.Printf("config copies: %s: %v", filepath.Base(f), err)
			return // try again at the next start
		}
		fixed++
	}
	if fixed > 0 {
		log.Printf("config copies: hid secrets in %d older copies", fixed)
	}
	a.st.SetSetting("snapsResealed", sealRule)
}

// writeSnapFile replaces a stored copy safely: a new file, then a rename.
func writeSnapFile(path string, b []byte) error {
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if _, err := zw.Write(b); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	tmp := path + ".part"
	if err := os.WriteFile(tmp, buf.Bytes(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (a *App) latestSnap() (int64, []byte) {
	var ts int64
	if a.st.db.QueryRow(`SELECT ts FROM config_snaps ORDER BY ts DESC LIMIT 1`).Scan(&ts) != nil {
		return 0, nil
	}
	b, err := a.loadSnap(ts)
	if err != nil {
		return 0, nil
	}
	return ts, b
}

// takeSnapshot downloads the configuration and stores it when it differs from
// the last copy. It returns the previous and the new copy.
func (a *App) takeSnapshot(ctx context.Context, c ConfigChange) (prev, cur []byte, saved bool, err error) {
	raw, err := a.opn.GetRaw(ctx, "/api/core/backup/download/this", 48<<20)
	if err != nil {
		return nil, nil, false, err
	}
	if !bytes.Contains(raw[:min(len(raw), 200)], []byte("<opnsense")) {
		return nil, nil, false, fmt.Errorf("config download: not an OPNsense configuration")
	}
	salt, err := a.snapSalt()
	if err != nil {
		return nil, nil, false, err
	}
	cur = redactConfig(raw, salt)
	_, prev = a.latestSnap()
	if prev != nil && bytes.Equal(prev, cur) {
		return prev, cur, false, nil
	}
	if err := os.MkdirAll(a.snapDir(), 0o700); err != nil {
		return prev, cur, false, err
	}
	ts := c.TS
	if ts == 0 {
		ts = time.Now().UnixMilli()
	}
	var last int64
	a.st.db.QueryRow(`SELECT COALESCE(MAX(ts),0) FROM config_snaps`).Scan(&last)
	if ts <= last {
		ts = last + 1
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	zw.Write(cur)
	zw.Close()
	tmp := a.snapPath(ts) + ".tmp"
	if err := os.WriteFile(tmp, buf.Bytes(), 0o600); err != nil {
		return prev, cur, false, err
	}
	if err := os.Rename(tmp, a.snapPath(ts)); err != nil {
		return prev, cur, false, err
	}
	if _, err := a.st.db.Exec(`INSERT OR REPLACE INTO config_snaps(ts, who, note, size) VALUES(?,?,?,?)`, ts, c.User, c.Desc, len(cur)); err != nil {
		return prev, cur, false, err
	}
	a.pruneSnaps()
	return prev, cur, true, nil
}

func (a *App) pruneSnaps() {
	cut := time.Now().Add(-snapKeep).UnixMilli()
	rows, err := a.st.db.Query(`SELECT ts FROM config_snaps WHERE ts < ? OR ts NOT IN (SELECT ts FROM config_snaps ORDER BY ts DESC LIMIT ?)`, cut, snapMax)
	if err != nil {
		return
	}
	var old []int64
	for rows.Next() {
		var ts int64
		rows.Scan(&ts)
		old = append(old, ts)
	}
	rows.Close()
	for _, ts := range old {
		os.Remove(a.snapPath(ts))
		a.st.db.Exec(`DELETE FROM config_snaps WHERE ts=?`, ts)
	}
}

// snapshotAndDrift runs after the backup list was read. It stores a new copy
// when the configuration changed and returns the important changes, if any.
func (a *App) snapshotAndDrift(ctx context.Context, latest ConfigChange) (title, body string, err error) {
	last, _ := strconv.ParseInt(a.st.Setting("lastSnapTS"), 10, 64)
	if latest.TS != 0 && latest.TS <= last {
		return "", "", nil
	}
	prev, cur, saved, err := a.takeSnapshot(ctx, latest)
	if err != nil {
		return "", "", err
	}
	a.st.SetSetting("lastSnapTS", strconv.FormatInt(latest.TS, 10))
	if !saved || prev == nil {
		return "", "", nil
	}
	changes, err := compareConfigs(prev, cur)
	if err != nil {
		return "", "", err
	}
	t, b := driftNote(changes, latest)
	return t, b, nil
}

// ---------- API ----------

func (a *App) handleSnapshots(w http.ResponseWriter, r *http.Request) {
	type snap struct {
		TS   int64  `json:"ts"`
		User string `json:"user"`
		Desc string `json:"desc"`
		Size int64  `json:"size"`
	}
	out := []snap{}
	rows, err := a.st.db.QueryContext(r.Context(), `SELECT ts, COALESCE(who,''), COALESCE(note,''), size FROM config_snaps ORDER BY ts DESC`)
	if err == nil {
		for rows.Next() {
			var s snap
			rows.Scan(&s.TS, &s.User, &s.Desc, &s.Size)
			out = append(out, s)
		}
		rows.Close()
	}
	writeJSON(w, out)
}

func (a *App) handleCompare(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, e1 := strconv.ParseInt(q.Get("from"), 10, 64)
	to, e2 := strconv.ParseInt(q.Get("to"), 10, 64)
	if e1 != nil || e2 != nil {
		jsonErr(w, 400, "from and to must be snapshot times")
		return
	}
	var n int
	a.st.db.QueryRow(`SELECT COUNT(*) FROM config_snaps WHERE ts IN (?, ?)`, from, to).Scan(&n)
	if n != 2 && !(from == to && n == 1) {
		jsonErr(w, 404, "unknown snapshot")
		return
	}
	ob, err := a.loadSnap(from)
	if err != nil {
		jsonErr(w, 500, "cannot read snapshot")
		return
	}
	nb, err := a.loadSnap(to)
	if err != nil {
		jsonErr(w, 500, "cannot read snapshot")
		return
	}
	changes, err := compareConfigs(ob, nb)
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	total := len(changes)
	if total > 2000 {
		changes = changes[:2000]
	}
	writeJSON(w, map[string]any{"from": from, "to": to, "total": total, "changes": changes})
}

// redactPairs hides the <value> of a property/value pair, unless its name is
// known to be harmless (safeName), with a fingerprint like redactConfig's.
func redactPairs(b []byte, salt string) []byte {
	return pairRe.ReplaceAllFunc(b, func(m []byte) []byte {
		sm := pairRe.FindSubmatchIndex(m)
		name, vs, ve := []byte(nil), sm[4], sm[5]
		if sm[2] >= 0 {
			name = m[sm[2]:sm[3]]
		} else {
			name, vs, ve = m[sm[8]:sm[9]], sm[6], sm[7]
		}
		v := bytes.TrimSpace(m[vs:ve])
		if safeName.Match(bytes.TrimSpace(name)) || len(v) == 0 || bytes.HasPrefix(v, []byte(hidden)) { // harmless, empty, or hidden already
			return m
		}
		sum := sha256.Sum256(append([]byte(salt), m[vs:ve]...))
		out := append([]byte{}, m[:vs]...)
		out = append(out, hidden+" #"+hex.EncodeToString(sum[:3])...)
		return append(out, m[ve:]...)
	})
}
