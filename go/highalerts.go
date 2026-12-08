package main

// High-severity alerts stay pinned at the top of the threats list for 24
// hours, however many low alerts come after them, until they are hidden.

import (
	"encoding/json"
	"net/http"
	"time"
)

const highSchema = `CREATE TABLE IF NOT EXISTS alert_hidden(k TEXT PRIMARY KEY, ts INTEGER);`

const pinFor = 24 * time.Hour

type pinnedAlert struct {
	Alert
	ID     string `json:"id"`
	Hidden bool   `json:"hidden"`
}

func (a *App) highAlerts(r *http.Request) []pinnedAlert {
	out := []pinnedAlert{}
	rows, err := a.st.db.QueryContext(r.Context(), `SELECT a.ts, a.k, a.sid, a.sig, a.sev, a.class, a.proto, a.src, a.sport, a.dst, a.dport, a.cc, a.action, a.iface, a.real_src, h.k IS NOT NULL
		FROM alerts a LEFT JOIN alert_hidden h ON h.k=a.k WHERE a.sev='High' AND a.ts>=?`+a.mutedSQL()+` ORDER BY a.ts DESC LIMIT 200`, time.Now().Add(-pinFor).UnixMilli())
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var x pinnedAlert
		rows.Scan(&x.TS, &x.ID, &x.SID, &x.Sig, &x.Sev, &x.Class, &x.Proto, &x.Src, &x.Sport, &x.Dst, &x.Dport, &x.CC, &x.Action, &x.Iface, &x.Real, &x.Hidden)
		if x.Real != "" {
			x.Via = a.proxyVia(x.Src)
		}
		out = append(out, x)
	}
	return out
}

func (a *App) handleHighAlerts(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, a.highAlerts(r))
}

func (a *App) handleHideAlert(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		ID   string `json:"id"`
		Hide bool   `json:"hide"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || req.ID == "" || len(req.ID) > 200 {
		jsonErr(w, 400, "bad request")
		return
	}
	var err error
	if req.Hide {
		_, err = a.st.db.Exec(`INSERT OR REPLACE INTO alert_hidden(k, ts) VALUES(?, ?)`, req.ID, time.Now().UnixMilli())
	} else {
		_, err = a.st.db.Exec(`DELETE FROM alert_hidden WHERE k=?`, req.ID)
	}
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	a.hub.Send("pinned", true)
	writeJSON(w, map[string]bool{"ok": true})
}

func (st *Store) purgeHidden() {
	st.db.Exec(`DELETE FROM alert_hidden WHERE ts < ?`, time.Now().Add(-2*pinFor).UnixMilli())
}
