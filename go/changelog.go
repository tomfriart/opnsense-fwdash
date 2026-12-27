package main

// What fwdash changed on OPNsense, and how to take it back. An undo is a change like any
// other: it goes on the list of pending changes and waits for the password.

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

const changeLogSchema = `CREATE TABLE IF NOT EXISTS change_log(n INTEGER PRIMARY KEY, id TEXT UNIQUE, ts INTEGER, who TEXT, path TEXT, body TEXT, about TEXT,
	k TEXT, was TEXT, state TEXT, undone INTEGER);
CREATE INDEX IF NOT EXISTS change_log_k ON change_log(k);`

const keepLogged = 2000 // changes

// wasBefore is what an undo needs to know, noted just before the change is made.
type wasBefore struct {
	Same    bool           `json:"same,omitempty"`    // it was like this already: there is nothing to take back
	Until   *int64         `json:"until,omitempty"`   // of the pause that ends, 0 = no end
	Sched   *PauseSchedule `json:"sched,omitempty"`   // as it was
	SkipEnd int64          `json:"skipEnd,omitempty"` // "allow internet now" lasts until then
	Log     *bool          `json:"log,omitempty"`     // of the sinkhole
	Quar    *Quarantine    `json:"quar,omitempty"`
	IP      string         `json:"ip,omitempty"` // of the device that was approved
	ID      string         `json:"id,omitempty"` // of the schedule that was made
}

type changeBody struct {
	IP      string `json:"ip"`
	CC      string `json:"cc"`
	MAC     string `json:"mac"`
	ID      any    `json:"id"`
	Dest    string `json:"dest"`
	Action  string `json:"action"`
	Minutes int    `json:"minutes"`
	Remove  bool   `json:"remove"`
	Resume  bool   `json:"resume"`
	Block   bool   `json:"block"`
	Delete  bool   `json:"delete"`
	Skip    *bool  `json:"skip"`
	Log     *bool  `json:"log"`
}

func (a *App) before(c Change) (w wasBefore) {
	var b changeBody
	json.Unmarshal(c.Body, &b)
	a.mu.RLock()
	defer a.mu.RUnlock()
	switch c.Path {
	case "/api/pause":
		until, on := a.more.Paused[b.IP]
		w.Same = on != b.Resume
		if b.Resume && on {
			w.Until = &until
		}
	case "/api/schedules":
		id, _ := b.ID.(string)
		for _, s := range a.more.Schedules {
			if s.ID == id && id != "" {
				s.Days = slices.Clone(s.Days)
				w.Sched = &s
				if _, end := s.activeAt(time.Now()); b.Skip != nil {
					w.SkipEnd = end.UnixMilli()
				}
			}
		}
	case "/api/sinkhole":
		on := a.more.SinkLog[b.IP]
		w.Log = &on
		has := slices.ContainsFunc(a.more.Sinkhole[b.IP], func(d SinkDest) bool { return strings.EqualFold(d.Dest, b.Dest) })
		w.Same = b.Dest != "" && has != b.Remove || b.Dest == "" && b.Log != nil && on == *b.Log
	case "/api/quarantine":
		q := a.quar
		w.Quar = &q
	case "/api/quarantine/approve":
		h, ok := a.more.Held[strings.ToLower(b.MAC)]
		w.IP, w.Same = h.IP, !ok
	}
	return w
}

// noteChange adds a change to the history. state: "ok", or "saved" while OPNsense does not use it yet.
func (a *App) noteChange(c Change, who string, w wasBefore, answer []byte, state string) {
	k := changeKey(c)
	if c.Path == "/api/schedules" && w.Sched == nil {
		var r struct {
			ID string `json:"id"`
		}
		json.Unmarshal(answer, &r)
		w.ID = r.ID
		k = c.Path + " " + r.ID
	}
	was, _ := json.Marshal(w)
	db := a.st.db
	// a change that is tried again has its line already, with what was there before
	if _, err := db.Exec(`INSERT OR IGNORE INTO change_log(id, ts, who, path, body, about, k, was, state, undone) VALUES(?,?,?,?,?,?,?,?,?,0)`,
		c.ID, time.Now().UnixMilli(), who, c.Path, string(c.Body), c.About, k, string(was), state); err != nil {
		log.Printf("changes: the history could not be written: %v", err)
		return
	}
	if c.Undoes != "" {
		db.Exec(`UPDATE change_log SET undone=? WHERE id=?`, time.Now().UnixMilli(), c.Undoes)
	}
	db.Exec(`DELETE FROM change_log WHERE n<=(SELECT MAX(n) FROM change_log)-?`, keepLogged)
}

// notedApplied: OPNsense uses everything that was saved.
func (a *App) notedApplied() { a.st.db.Exec(`UPDATE change_log SET state='ok' WHERE state='saved'`) }

type loggedChange struct {
	N       int64           `json:"n"`
	ID      string          `json:"id"`
	TS      int64           `json:"ts"`
	Who     string          `json:"who"`
	Path    string          `json:"path"`
	Body    json.RawMessage `json:"body"`
	About   string          `json:"about,omitempty"`
	State   string          `json:"state"`
	Undone  int64           `json:"undone,omitempty"`
	CanUndo bool            `json:"canUndo"`

	key    string
	was    wasBefore
	newest bool // of the changes of the same thing
}

const loggedCols = `SELECT n, id, ts, who, path, body, about, state, undone, k, was, NOT EXISTS(SELECT 1 FROM change_log y WHERE y.k=x.k AND y.n>x.n) FROM change_log x `

func scanLogged(row interface{ Scan(...any) error }) (l loggedChange, err error) {
	var body, was string
	err = row.Scan(&l.N, &l.ID, &l.TS, &l.Who, &l.Path, &body, &l.About, &l.State, &l.Undone, &l.key, &was, &l.newest)
	l.Body = json.RawMessage(body)
	json.Unmarshal([]byte(was), &l.was)
	return l, err
}

// undoOf gives the change that takes l back, or nil: it was taken back or changed again
// later, it ended by itself, or OPNsense has no way back (an unban, a restart).
func undoOf(l loggedChange, now time.Time) *Change {
	if l.Undone > 0 || !l.newest || l.State != "ok" || l.was.Same {
		return nil
	}
	var b changeBody
	json.Unmarshal(l.Body, &b)
	do := func(path string, body any) *Change {
		j, _ := json.Marshal(body)
		return &Change{Path: path, Body: j, About: l.About, Undoes: l.ID}
	}
	type m = map[string]any
	switch l.Path {
	case "/api/block":
		if b.Remove {
			return do(l.Path, m{"ip": b.IP})
		}
		return do(l.Path, m{"ip": b.IP, "remove": true})
	case "/api/geoip":
		return do(l.Path, m{"cc": b.CC, "block": !b.Block})
	case "/api/pause":
		if !b.Resume {
			if b.Minutes > 0 && now.UnixMilli() > l.TS+int64(b.Minutes)*60_000 {
				return nil
			}
			return do(l.Path, m{"ip": b.IP, "resume": true})
		}
		if l.was.Until == nil {
			return nil
		}
		left := 0
		if u := *l.was.Until; u > 0 {
			if left = int((u - now.UnixMilli() + 59_999) / 60_000); left <= 0 {
				return nil
			}
		}
		return do(l.Path, m{"ip": b.IP, "minutes": left})
	case "/api/schedules":
		s := l.was.Sched
		switch {
		case s == nil && l.was.ID != "":
			return do(l.Path, m{"id": l.was.ID, "ip": b.IP, "delete": true})
		case s == nil:
			return nil
		case b.Skip != nil:
			if now.UnixMilli() >= l.was.SkipEnd {
				return nil
			}
			return do(l.Path, m{"id": s.ID, "ip": s.IP, "skip": !*b.Skip})
		case b.Delete:
			again := *s
			again.ID = ""
			return do(l.Path, again)
		}
		return do(l.Path, s)
	case "/api/sinkhole":
		switch {
		case b.Dest == "":
			return do(l.Path, m{"ip": b.IP, "log": l.was.Log})
		case b.Remove:
			return do(l.Path, m{"ip": b.IP, "dest": b.Dest, "log": l.was.Log})
		}
		return do(l.Path, m{"ip": b.IP, "dest": b.Dest, "remove": true})
	case "/api/quarantine":
		if l.was.Quar == nil {
			return nil
		}
		q := *l.was.Quar
		q.Nets, q.Never = append([]string{}, q.Nets...), append([]string{}, q.Never...)
		return do(l.Path, q)
	case "/api/quarantine/approve": // it is known now, so it cannot wait for approval again
		if net.ParseIP(l.was.IP) == nil {
			return nil
		}
		return do("/api/pause", m{"ip": l.was.IP, "minutes": 0})
	case "/api/service":
		if to := map[string]string{"stop": "start", "start": "stop"}[b.Action]; to != "" {
			var all map[string]any
			json.Unmarshal(l.Body, &all)
			all["action"] = to
			return do(l.Path, all)
		}
	}
	return nil
}

// GET ?before=n&max=n: the newest changes first
func (a *App) handleChangeLog(w http.ResponseWriter, r *http.Request) {
	before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	most, _ := strconv.Atoi(r.URL.Query().Get("max"))
	if most < 1 || most > 200 {
		most = 50
	}
	if before <= 0 {
		before = 1 << 62
	}
	rows, err := a.st.db.QueryContext(r.Context(), loggedCols+`WHERE n<? ORDER BY n DESC LIMIT ?`, before, most+1)
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	list := []loggedChange{}
	for rows.Next() {
		l, err := scanLogged(rows)
		if err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		l.CanUndo = undoOf(l, time.Now()) != nil
		list = append(list, l)
	}
	more := len(list) > most
	writeJSON(w, map[string]any{"list": list[:min(len(list), most)], "more": more})
}

func (a *App) undoChange(ctx context.Context, id string) *Change {
	l, err := scanLogged(a.st.db.QueryRowContext(ctx, loggedCols+`WHERE id=?`, id))
	if err != nil {
		return nil
	}
	return undoOf(l, time.Now())
}

// actChange is what a button in a notification does, as a change for the history.
func (a *App) actChange(x Act) (c Change, ok bool) {
	body := func(path string, b map[string]any) (Change, bool) {
		j, _ := json.Marshal(b)
		return Change{ID: "act-" + strconv.FormatInt(time.Now().UnixNano(), 36), Path: path, Body: j}, true
	}
	switch x.Kind {
	case "block":
		return body("/api/block", map[string]any{"ip": x.Target})
	case "approve":
		c, ok = body("/api/quarantine/approve", map[string]any{"mac": x.Target})
		a.mu.RLock()
		h := a.more.Held[x.Target]
		a.mu.RUnlock()
		if c.About = h.Name; c.About == "" {
			c.About = h.IP
		}
		return c, ok
	case "pause":
		if ip := a.leaseIP(x.Target); ip != "" {
			return body("/api/pause", map[string]any{"ip": ip, "minutes": 0})
		}
	}
	return c, false
}

func (a *App) leaseIP(mac string) (ip string) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, l := range a.leases {
		if l.MAC == mac {
			ip = l.IP
		}
	}
	return ip
}
