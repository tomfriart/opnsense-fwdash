package main

// Buttons in ntfy notifications: block a sender, let a new device in, or pause it,
// from the phone. The phone then calls /api/act/<code> on fwdash itself.
//
// That call carries no login and may come from another web page (the ntfy web app), so
// the code is the only key to it: 128 random bits, made when the message is sent, stored
// as a hash, good for one action on one target, once, for a day. WEB_ALLOW and the check
// of the host name still apply (guard.go). Opening the address does nothing: only POST acts.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const actsSchema = `
CREATE TABLE IF NOT EXISTS outbox_acts(notif INTEGER, created INTEGER, acts TEXT, PRIMARY KEY(notif, created));
CREATE TABLE IF NOT EXISTS act_codes(hash TEXT PRIMARY KEY, kind TEXT, target TEXT, expires INTEGER, used INTEGER);
`

const (
	actPath = "/api/act/"
	actLife = 24 * time.Hour
)

// Act is what a button does. Label is what it says.
type Act struct {
	Kind   string `json:"kind"`   // "block" an address, "approve" or "pause" a device, or "test"
	Target string `json:"target"` // an address, or the MAC of the device
	Label  string `json:"label"`
}

// ---------- the codes ----------

func codeHash(code string) string {
	h := sha256.Sum256([]byte(code))
	return hex.EncodeToString(h[:])
}

// newCode stores what a button may do and gives the code for it.
func (s *Store) newCode(x Act, now time.Time) (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	code := hex.EncodeToString(b)
	if _, err := s.db.Exec(`DELETE FROM act_codes WHERE expires<?`, now.UnixMilli()); err != nil {
		return "", err
	}
	_, err := s.db.Exec(`INSERT INTO act_codes VALUES(?,?,?,?,0)`, codeHash(code), x.Kind, x.Target, now.Add(actLife).UnixMilli())
	return code, err
}

// takeCode uses a code up: of two calls at the same time, one gets the action.
func (s *Store) takeCode(code string, now time.Time) (x Act, ok bool, err error) {
	h := codeHash(code)
	r, err := s.db.Exec(`UPDATE act_codes SET used=1 WHERE hash=? AND used=0 AND expires>=?`, h, now.UnixMilli())
	if err != nil {
		return x, false, err
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return x, false, nil
	}
	err = s.db.QueryRow(`SELECT kind, target FROM act_codes WHERE hash=?`, h).Scan(&x.Kind, &x.Target)
	return x, err == nil, err
}

// giveBack makes a code work again after its action failed, so the button can be tried again.
func (s *Store) giveBack(code string) {
	if _, err := s.db.Exec(`UPDATE act_codes SET used=0 WHERE hash=?`, codeHash(code)); err != nil {
		log.Printf("notification button: %v", err)
	}
}

// ---------- with the notification ----------

func addActs(tx *sql.Tx, id, created int64, acts []Act) error {
	if len(acts) == 0 {
		return nil
	}
	b, _ := json.Marshal(acts)
	_, err := tx.Exec(`INSERT OR REPLACE INTO outbox_acts VALUES(?,?,?)`, id, created, string(b))
	return err
}

func (s *Store) actsOf(j outJob) (acts []Act) {
	var v string
	if s.db.QueryRow(`SELECT acts FROM outbox_acts WHERE notif=? AND created=?`, j.id, j.created).Scan(&v) == nil {
		json.Unmarshal([]byte(v), &acts)
	}
	return acts
}

// buttons makes the "Actions" header of ntfy (at most three), each with a fresh code.
func (n *Notifier) buttons(cfg NotifySettings, acts []Act) string {
	if cfg.FwdashURL == "" {
		return ""
	}
	var out []string
	for _, x := range acts[:min(len(acts), 3)] {
		code, err := n.st.newCode(x, time.Now())
		if err != nil {
			log.Printf("notification button: %v", err)
			continue
		}
		label := strings.NewReplacer(`"`, "", `'`, "", ",", " ", ";", " ").Replace(headerSafe(x.Label))
		out = append(out, fmt.Sprintf(`http, "%s", "%s%s%s", method=POST, clear=true`, label, cfg.FwdashURL, actPath, code))
	}
	return strings.Join(out, "; ")
}

// cleanFwdashURL checks the address the phone opens fwdash by: a server, nothing behind it.
func cleanFwdashURL(s string) (string, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "/")
	if s == "" {
		return "", nil
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(s, "\"',; ") {
		return "", fmt.Errorf("the address of fwdash must look like http://192.168.1.2:8084, with nothing behind it")
	}
	return s, nil
}

// blockButton offers to block a sender on the internet, when blocking is set up.
func (a *App) blockButton(ctx context.Context, addr string) []Act {
	ip := net.ParseIP(addr)
	if ip == nil || isPrivate(ip) {
		return nil
	}
	a.mu.RLock()
	self := a.fwIPs[ip.String()]
	a.mu.RUnlock()
	if self || !a.aliasThere(ctx, blocklistAlias) {
		return nil // not set up: that needs a yes on the page first
	}
	return []Act{{Kind: "block", Target: ip.String(), Label: "Block " + ip.String()}}
}

type aliasSeen struct {
	at time.Time
	ok bool
}

// aliasThere: a button only works with its alias on OPNsense. The answer is kept for five
// minutes, as threats can come many at a time.
func (a *App) aliasThere(ctx context.Context, name string) bool {
	if !a.notif.hasButtons() {
		return false
	}
	a.mu.RLock()
	s := a.there[name]
	a.mu.RUnlock()
	if time.Since(s.at) < 5*time.Minute {
		return s.ok
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	uuid, err := a.aliasUUID(ctx, name)
	if err != nil {
		return false
	}
	a.mu.Lock()
	if a.there == nil {
		a.there = map[string]aliasSeen{}
	}
	a.there[name] = aliasSeen{time.Now(), uuid != ""}
	a.mu.Unlock()
	return uuid != ""
}

// hasButtons: ntfy is in use and knows where fwdash is.
func (n *Notifier) hasButtons() bool {
	c := n.Settings()
	return c.NtfyURL != "" && c.FwdashURL != ""
}

// ---------- the call ----------

func (a *App) handleAct(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Access-Control-Allow-Origin", "*") // the ntfy web app is another site; the code is the key
	switch r.Method {
	case "OPTIONS":
		h.Set("Access-Control-Allow-Methods", "POST")
		w.WriteHeader(http.StatusNoContent)
		return
	case "POST":
	default:
		jsonErr(w, 405, "this address belongs to a button in a notification")
		return
	}
	code := strings.TrimPrefix(r.URL.Path, actPath)
	if !isAct(r) || len(code) != 32 {
		jsonErr(w, 404, "unknown button")
		return
	}
	x, ok, err := a.st.takeCode(code, time.Now())
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	if !ok {
		jsonErr(w, 410, "this button was used already, or is over a day old")
		return
	}
	// the phone may hang up early: finish what was started
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 40*time.Second)
	defer cancel()
	c, noted := a.actChange(x)
	was := a.before(c)
	if err := a.doAct(ctx, x); err != nil {
		a.st.giveBack(code)
		log.Printf("notification button: %s %s failed: %v", x.Kind, x.Target, err)
		jsonErr(w, 502, err.Error())
		return
	}
	log.Printf("notification button: %s %s, from %s", x.Kind, x.Target, hostOnly(r.RemoteAddr))
	if noted {
		a.noteChange(c, "a button in ntfy", was, nil, "ok")
		a.sendChanges() // the history on the page looks again
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *App) doAct(ctx context.Context, x Act) error {
	switch x.Kind {
	case "test":
		return nil
	case "block":
		ip := net.ParseIP(x.Target)
		if ip == nil {
			return fmt.Errorf("invalid address")
		}
		_, err := a.blockAddr(ctx, ip, false, false)
		return err
	case "approve":
		return a.approveDevice(ctx, x.Target)
	case "pause":
		p := net.ParseIP(a.leaseIP(x.Target))
		if p == nil {
			return fmt.Errorf("this device is not on the network now")
		}
		return a.pauseDevice(ctx, p, 0, false)
	}
	return fmt.Errorf("unknown action")
}

// isAct: a request of a button, which has its own key and needs no login. Only the exact
// address counts, not one that leads elsewhere with an encoded slash.
func isAct(r *http.Request) bool {
	code, ok := strings.CutPrefix(r.URL.Path, actPath)
	return ok && code != "" && r.URL.RawPath == "" && !strings.ContainsAny(code, "/.\\")
}
