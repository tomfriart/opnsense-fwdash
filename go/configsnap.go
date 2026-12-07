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
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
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
func (a *App) snapSalt() string {
	if s := a.st.Setting("snapSalt"); s != "" {
		return s
	}
	b := make([]byte, 16)
	rand.Read(b)
	s := hex.EncodeToString(b)
	a.st.SetSetting("snapSalt", s)
	return s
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
		if bytes.IndexByte(val, '<') >= 0 || len(bytes.TrimSpace(val)) == 0 {
			continue // a container, or empty
		}
		sum := sha256.Sum256(append([]byte(salt), val...))
		out.Write(b[pos:end])
		out.WriteString(hidden + " #" + hex.EncodeToString(sum[:3]))
		pos = end + closeAt
	}
	out.Write(b[pos:])
	return out.Bytes()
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

func (a *App) latestSnap() (int64, []byte) {
	var ts int64
	if a.st.db.QueryRow(`SELECT ts FROM config_snaps ORDER BY ts DESC LIMIT 1`).Scan(&ts) != nil {
		return 0, nil
	}
	b, err := readSnap(a.snapPath(ts))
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
	cur = redactConfig(raw, a.snapSalt())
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

// ---------- structural comparison ----------

type xnode struct {
	name string
	uuid string
	text string
	kids []*xnode
}

func parseXMLTree(b []byte) (*xnode, error) {
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = false
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	root := &xnode{}
	stack := []*xnode{root}
	for {
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		top := stack[len(stack)-1]
		switch t := t.(type) {
		case xml.StartElement:
			n := &xnode{name: t.Name.Local}
			for _, at := range t.Attr {
				if at.Name.Local == "uuid" {
					n.uuid = at.Value
				}
			}
			top.kids = append(top.kids, n)
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			top.text += string(t)
		}
	}
	if len(root.kids) == 0 {
		return nil, fmt.Errorf("empty document")
	}
	return root.kids[0], nil
}

type cfgSection struct {
	prefix, title string
	important     bool
}

// The longest matching prefix wins. Others are named after their path.
var cfgSections = []cfgSection{
	{"OPNsense/IDS/general", "Intrusion detection", true},
	{"OPNsense/IDS/policies", "IDS policies", true},
	{"OPNsense/IDS/rules", "IDS rule changes", true},
	{"OPNsense/IDS/files", "IDS rulesets", true},
	{"OPNsense/IDS/userDefinedRules", "IDS custom rules", true},
	{"OPNsense/IDS", "Intrusion detection", false},
	{"filter", "Firewall rules", true},
	{"OPNsense/Firewall/Filter", "Firewall rules", true},
	{"nat", "NAT / port forwards", true},
	{"OPNsense/Firewall/Alias", "Aliases", true},
	{"system/user", "Users", true},
	{"system/group", "Groups", true},
	{"system/webgui", "Web GUI access", true},
	{"system/ssh", "SSH access", true},
	{"system/authserver", "Login servers", true},
	{"OPNsense/wireguard", "WireGuard", true},
	{"interfaces", "Interfaces", false},
	{"OPNsense/Kea", "DHCP", false},
	{"OPNsense/HAProxy", "HAProxy", false},
	{"OPNsense/Zenarmor", "Zenarmor", false},
	{"OPNsense/monit", "Monit", false},
	{"OPNsense/AcmeClient", "ACME certificates", false},
}

// sectionOf finds the section of a path of tag names (without the root).
func sectionOf(tags []string) cfgSection {
	p := strings.Join(tags, "/")
	best := cfgSection{}
	for _, s := range cfgSections {
		if (p == s.prefix || strings.HasPrefix(p, s.prefix+"/")) && len(s.prefix) > len(best.prefix) {
			best = s
		}
	}
	if best.prefix != "" {
		return best
	}
	n := 1
	if len(tags) > 1 && tags[0] == "OPNsense" {
		n = 2
	}
	n = min(n, len(tags))
	return cfgSection{prefix: strings.Join(tags[:n], "/"), title: strings.Join(tags[:n], " › ")}
}

// Tags that are list items even when there is only one of them.
var listTags = map[string]bool{"rule": true, "user": true, "group": true, "item": true, "alias": true, "policy": true,
	"server": true, "client": true, "peer": true, "reservation": true, "subnet4": true, "vlan": true, "gateway_item": true,
	"authserver": true, "cert": true, "ca": true, "backend": true, "frontend": true, "file": true}

var labelTags = []string{"descr", "description", "name", "username", "hostname", "sid", "filename", "label"}

func childText(n *xnode, name string) string {
	for _, k := range n.kids {
		if k.name == name && len(k.kids) == 0 {
			return strings.TrimSpace(k.text)
		}
	}
	return ""
}

func itemLabel(n *xnode) string {
	for _, t := range labelTags {
		if v := childText(n, t); v != "" && !strings.HasPrefix(v, hidden) {
			if t == "sid" {
				return "SID " + v
			}
			return v
		}
	}
	return ""
}

type cfgItem struct {
	section cfgSection
	label   string
}

type flatCfg struct {
	leaves   map[string]string // key → value
	leafItem map[string]string // leaf key → key of its innermost item ("" = none)
	leafPath map[string]string // leaf key → readable field name (inside its item)
	leafSec  map[string]cfgSection
	items    map[string]cfgItem
}

func flattenConfig(root *xnode) *flatCfg {
	f := &flatCfg{leaves: map[string]string{}, leafItem: map[string]string{}, leafPath: map[string]string{}, leafSec: map[string]cfgSection{}, items: map[string]cfgItem{}}
	var walk func(n *xnode, key string, tags []string, item, field string)
	walk = func(n *xnode, key string, tags []string, item, field string) {
		count := map[string]int{}
		for _, k := range n.kids {
			count[k.name]++
		}
		seen := map[string]int{}
		for i, k := range n.kids {
			ktags := append(tags[:len(tags):len(tags)], k.name)
			if len(tags) == 0 && k.name == "revision" {
				continue // changes with every save
			}
			isItem := k.uuid != "" || len(k.kids) > 0 && (count[k.name] > 1 || listTags[k.name])
			seg, kitem, kfield := k.name, item, field
			if isItem {
				label := itemLabel(k)
				id := k.uuid
				if id == "" {
					id = label
				}
				if id == "" {
					id = "#" + strconv.Itoa(i)
				}
				id = strings.ReplaceAll(id, "/", "∕")
				seen[k.name+"\x00"+id]++
				if c := seen[k.name+"\x00"+id]; c > 1 {
					id += "#" + strconv.Itoa(c)
				}
				seg = k.name + "{" + id + "}"
				if label == "" {
					label = k.name + " " + strings.TrimPrefix(id, "#")
					if k.uuid != "" {
						label = k.name + " " + k.uuid[:min(8, len(k.uuid))]
					}
				}
				kitem, kfield = key+"/"+seg, ""
				f.items[kitem] = cfgItem{section: sectionOf(ktags), label: label}
			} else if kfield == "" {
				kfield = k.name
			} else {
				kfield += " › " + k.name
			}
			kkey := key + "/" + seg
			if len(k.kids) == 0 {
				sec := sectionOf(ktags)
				if kitem == "" { // name the field from its section, not from the root
					depth := len(strings.Split(sec.prefix, "/"))
					kfield = strings.Join(ktags[min(depth, len(ktags)-1):], " › ")
				}
				f.leaves[kkey] = strings.TrimSpace(k.text)
				f.leafItem[kkey] = kitem
				f.leafPath[kkey] = kfield
				f.leafSec[kkey] = sec
				continue
			}
			walk(k, kkey, ktags, kitem, kfield)
		}
	}
	walk(root, "", nil, "", "")
	return f
}

type CfgChange struct {
	Section   string `json:"section"`
	Item      string `json:"item,omitempty"`
	Field     string `json:"field,omitempty"`
	Kind      string `json:"kind"` // add, del, mod
	Old       string `json:"old,omitempty"`
	New       string `json:"new,omitempty"`
	Important bool   `json:"important,omitempty"`
}

func shortVal(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 80 {
		return string(r[:77]) + "…"
	}
	return s
}

// compareConfigs lists what changed between two configurations: items that
// were added or removed (once, not every field) and fields that changed.
func compareConfigs(oldB, newB []byte) ([]CfgChange, error) {
	ot, err := parseXMLTree(oldB)
	if err != nil {
		return nil, err
	}
	nt, err := parseXMLTree(newB)
	if err != nil {
		return nil, err
	}
	o, n := flattenConfig(ot), flattenConfig(nt)
	var out []CfgChange
	within := func(key string, set map[string]bool) bool {
		for p := key; p != ""; p = p[:max(0, strings.LastIndex(p, "/"))] {
			if set[p] {
				return true
			}
		}
		return false
	}
	added, removed := map[string]bool{}, map[string]bool{}
	keys := func(m map[string]cfgItem) []string {
		l := make([]string, 0, len(m))
		for k := range m {
			l = append(l, k)
		}
		sort.Strings(l)
		return l
	}
	for _, k := range keys(n.items) {
		if _, ok := o.items[k]; !ok && !within(k, added) {
			added[k] = true
			it := n.items[k]
			out = append(out, CfgChange{Section: it.section.title, Item: it.label, Kind: "add", Important: it.section.important})
		}
	}
	for _, k := range keys(o.items) {
		if _, ok := n.items[k]; !ok && !within(k, removed) {
			removed[k] = true
			it := o.items[k]
			out = append(out, CfgChange{Section: it.section.title, Item: it.label, Kind: "del", Important: it.section.important})
		}
	}
	all := map[string]bool{}
	for k := range o.leaves {
		all[k] = true
	}
	for k := range n.leaves {
		all[k] = true
	}
	lk := make([]string, 0, len(all))
	for k := range all {
		lk = append(lk, k)
	}
	sort.Strings(lk)
	for _, k := range lk {
		if within(k, added) || within(k, removed) {
			continue
		}
		ov, inO := o.leaves[k]
		nv, inN := n.leaves[k]
		if inO && inN && ov == nv {
			continue
		}
		fl := n
		if !inN {
			fl = o
		}
		sec := fl.leafSec[k]
		c := CfgChange{Section: sec.title, Field: fl.leafPath[k], Kind: "mod", Old: shortVal(ov), New: shortVal(nv), Important: sec.important}
		if it := fl.leafItem[k]; it != "" {
			c.Item = fl.items[it].label
		}
		if strings.HasPrefix(ov, hidden) || strings.HasPrefix(nv, hidden) {
			c.Old, c.New = "", ""
			c.Field += " (secret)"
		}
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Important != out[j].Important {
			return out[i].Important
		}
		return out[i].Section < out[j].Section
	})
	return out, nil
}

// changeLine is the short text of one change, for notifications.
func changeLine(c CfgChange) string {
	what := c.Section + ": "
	if c.Item != "" {
		what += c.Item
	}
	switch c.Kind {
	case "add":
		return "+ " + what + " added"
	case "del":
		return "− " + what + " removed"
	}
	if c.Item != "" && c.Field != "" {
		what += " · "
	}
	what += c.Field
	if c.Old == "" && c.New == "" {
		return "~ " + what + " changed"
	}
	show := func(s string) string {
		if s == "" {
			return "(empty)"
		}
		return s
	}
	return "~ " + what + ": " + show(c.Old) + " → " + show(c.New)
}

// driftNote is the notification for important changes, or "" if there are none.
func driftNote(changes []CfgChange, by ConfigChange) (title, body string) {
	var lines []string
	n := 0
	for _, c := range changes {
		if !c.Important {
			continue
		}
		n++
		if len(lines) < 6 {
			lines = append(lines, changeLine(c))
		}
	}
	if n == 0 {
		return "", ""
	}
	if n > len(lines) {
		lines = append(lines, fmt.Sprintf("+%d more (see Compare versions in fwdash)", n-len(lines)))
	}
	head := strings.TrimSpace(strings.Split(by.User, "@")[0])
	if by.Desc != "" {
		if head != "" {
			head += ": "
		}
		head += by.Desc
	}
	if head != "" {
		lines = append([]string{head}, lines...)
	}
	return "Important firewall settings changed", strings.Join(lines, "\n")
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
	ob, err := readSnap(a.snapPath(from))
	if err != nil {
		jsonErr(w, 500, "cannot read snapshot")
		return
	}
	nb, err := readSnap(a.snapPath(to))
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
