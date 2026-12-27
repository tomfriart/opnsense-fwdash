package main

// Threat counts and lists come from the database, not from the short buffer
// of recent alerts (alertRing), so a burst of low-severity alerts can't hide
// medium and high ones or cap the counts. High-severity alerts stay pinned at
// the top of the threats list for 24 hours, until they are hidden.

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	threatListHigh = 500 // high, and as many medium, alerts in a list
	threatListLow  = 200 // newest low alerts in a list
	pinFor         = 24 * time.Hour
)

const highSchema = `CREATE TABLE IF NOT EXISTS alert_hidden(k TEXT PRIMARY KEY, ts INTEGER);`

// countThreats counts alerts per severity ("High", "Med", "Low") since a
// time, without muted signatures. Long ranges count the hourly rollup.
func (a *App) countThreats(ctx context.Context, since int64, long bool) (map[string]int, error) {
	q := `SELECT sev, COUNT(*) FROM alerts WHERE ts>=?`
	if long {
		q = `SELECT sev, COALESCE(SUM(n),0) FROM alerts_h WHERE ts>=?`
	}
	rows, err := a.st.db.QueryContext(ctx, q+a.mutedSQL()+` GROUP BY sev`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{"High": 0, "Med": 0, "Low": 0}
	for rows.Next() {
		var sev string
		var n int
		if rows.Scan(&sev, &n) == nil {
			if _, ok := out[sev]; !ok {
				sev = "Low"
			}
			out[sev] += n
		}
	}
	return out, rows.Err()
}

// recountThreats refreshes the last-hour counts of the live KPI tile. It runs
// on its own timer: the counts drop as alerts age, also when none arrive.
func (a *App) recountThreats(ctx context.Context) error {
	c, err := a.countThreats(ctx, time.Now().Add(-time.Hour).UnixMilli(), false)
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.threats1h = c
	a.mu.Unlock()
	return nil
}

type ThreatSet struct {
	From   int64          `json:"from"`
	To     int64          `json:"to"`
	Counts map[string]int `json:"counts"`
	Alerts []Alert        `json:"alerts"` // oldest first
}

// threatSet lists the high alerts of the range (up to 500), the medium ones (up
// to 500) and the newest low ones (up to 200), with the exact counts. Each has its
// own limit, so many medium alerts can't push out the high ones.
func (a *App) threatSet(ctx context.Context, since int64, long bool) ThreatSet {
	set := ThreatSet{From: since, To: time.Now().UnixMilli()}
	set.Counts, _ = a.countThreats(ctx, since, long)
	if set.Counts == nil {
		set.Counts = map[string]int{"High": 0, "Med": 0, "Low": 0}
	}
	m := a.mutedSQL()
	hi := a.queryAlerts(ctx, `WHERE ts>=? AND sev='High'`+m+` ORDER BY ts DESC LIMIT ?`, since, threatListHigh)
	med := a.queryAlerts(ctx, `WHERE ts>=? AND sev NOT IN ('High','Low')`+m+` ORDER BY ts DESC LIMIT ?`, since, threatListHigh)
	lo := a.queryAlerts(ctx, `WHERE ts>=? AND sev='Low'`+m+` ORDER BY ts DESC LIMIT ?`, since, threatListLow)
	set.Alerts = append(append(hi, med...), lo...)
	sort.SliceStable(set.Alerts, func(i, j int) bool { return set.Alerts[i].TS < set.Alerts[j].TS })
	return set
}

// goneAlert is a signature with high or medium alerts of which only the totals
// per hour are left: who sent them and to whom is no longer stored.
type goneAlert struct {
	SID int    `json:"sid"`
	Sig string `json:"sig"` // empty when no alert with this signature is stored any more
	Sev string `json:"sev"`
	N   int    `json:"n"`
	TS  int64  `json:"ts"` // the last hour it was seen
}

// goneAlerts lists what countThreats counts in a long range and threatSet can't
// list: per hour and signature, the total minus the alerts that are still stored.
func (a *App) goneAlerts(ctx context.Context, since, until int64) []goneAlert {
	out := []goneAlert{}
	end := (until/hourMS + 1) * hourMS // whole hours, as the totals are
	rows, err := a.st.db.QueryContext(ctx, `
		WITH kept AS (SELECT (ts/3600000)*3600000 h, sid, sev, COUNT(*) n FROM alerts WHERE ts>=? AND ts<? AND sev<>'Low' GROUP BY 1, 2, 3)
		SELECT sid, sev, SUM(d), MAX(ts) FROM (
			SELECT t.ts, t.sid, t.sev, t.n-COALESCE(k.n,0) d FROM alerts_h t
			LEFT JOIN kept k ON k.h=t.ts AND k.sid=t.sid AND k.sev=t.sev
			WHERE t.ts>=? AND t.ts<? AND t.sev<>'Low')
		WHERE d>0`+a.mutedSQL()+` GROUP BY sid, sev ORDER BY MAX(ts) DESC`, since, end, since, end)
	if err != nil {
		log.Printf("threats: %v", err)
		return out
	}
	ids := []string{}
	for rows.Next() {
		var g goneAlert
		if rows.Scan(&g.SID, &g.Sev, &g.N, &g.TS) == nil {
			out = append(out, g)
			ids = append(ids, strconv.Itoa(g.SID))
		}
	}
	rows.Close()
	if len(out) == 0 {
		return out
	}
	sigs := map[int]string{}
	if rows, err := a.st.db.QueryContext(ctx, `SELECT sid, MAX(sig) FROM alerts WHERE sid IN (`+strings.Join(ids, ",")+`) GROUP BY sid`); err == nil {
		for rows.Next() {
			var sid int
			var sig string
			if rows.Scan(&sid, &sig) == nil {
				sigs[sid] = sig
			}
		}
		rows.Close()
	}
	for i := range out {
		out[i].Sig = sigs[out[i].SID]
	}
	return out
}

// GET /api/threats?range=live|1h|24h|... ("live" = the last hour)
func (a *App) handleThreats(w http.ResponseWriter, r *http.Request) {
	rng := r.URL.Query().Get("range")
	dur := time.Hour
	bucket := int64(0)
	if rng != "" && rng != "live" {
		dur, bucket = rangeOf(rng)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	writeJSON(w, a.threatSet(ctx, time.Now().Add(-dur).UnixMilli(), bucket >= 3600))
}

// ---------- high-severity alerts pinned for 24 hours ----------

// A firewall under attack logs thousands of high alerts a day from a few senders,
// each trying many signatures: the pinned list has one row per sender. Behind one of
// our own proxies that is the real sender.

type pinnedSig struct {
	SID int    `json:"sid"`
	Sig string `json:"sig"`
	N   int    `json:"n"`
}

type pinnedSender struct {
	ID       string      `json:"id"` // "src:<ip>", the key to hide it
	Src      string      `json:"src"`
	Via      string      `json:"via,omitempty"` // the proxy it came through
	CC       string      `json:"cc"`
	N        int         `json:"n"`
	First    int64       `json:"first"`
	Last     int64       `json:"ts"`
	Dst      string      `json:"dst"` // the target, when there is only one
	Dport    int         `json:"dport,omitempty"`
	Dsts     int         `json:"dsts"`
	Detected int         `json:"detected"` // only logged, not blocked
	Sigs     []pinnedSig `json:"sigs"`     // most frequent first
	Hidden   bool        `json:"hidden"`
}

func (a *App) highAlerts(ctx context.Context) []pinnedSender {
	out := []pinnedSender{}
	rows, err := a.st.db.QueryContext(ctx, `SELECT CASE WHEN real_src<>'' THEN real_src ELSE src END who, sid, MAX(sig), COUNT(*), MIN(ts), MAX(ts), MIN(dst), COUNT(DISTINCT dst), MAX(dport), MAX(cc),
		SUM(LOWER(action) NOT IN (`+blockedActions+`)), MAX(CASE WHEN real_src<>'' THEN src ELSE '' END)
		FROM alerts WHERE sev='High' AND ts>=?`+a.mutedSQL()+` GROUP BY who, sid`, time.Now().Add(-pinFor).UnixMilli())
	if err != nil {
		return out
	}
	by := map[string]*pinnedSender{}
	dsts := map[string]map[string]bool{}
	for rows.Next() {
		var src, sig, dst, cc, proxy string
		var sid, n, nd, dport, det int
		var first, last int64
		if rows.Scan(&src, &sid, &sig, &n, &first, &last, &dst, &nd, &dport, &cc, &det, &proxy) != nil {
			continue
		}
		p := by[src]
		if p == nil {
			p = &pinnedSender{ID: "src:" + src, Src: src, CC: cc, First: first, Dst: dst, Dport: dport}
			by[src] = p
			dsts[src] = map[string]bool{}
		}
		if proxy != "" && p.Via == "" {
			p.Via = a.proxyVia(proxy)
		}
		p.N += n
		p.Detected += det
		p.First, p.Last = min(p.First, first), max(p.Last, last)
		dsts[src][dst] = true
		p.Dsts = max(p.Dsts, nd) // one signature may hit several targets
		p.Sigs = append(p.Sigs, pinnedSig{SID: sid, Sig: sig, N: n})
	}
	rows.Close()
	hidden := map[string]int64{}
	if hr, err := a.st.db.QueryContext(ctx, `SELECT k, ts FROM alert_hidden WHERE k LIKE 'src:%'`); err == nil {
		for hr.Next() {
			var k string
			var ts int64
			if hr.Scan(&k, &ts) == nil {
				hidden[k] = ts
			}
		}
		hr.Close()
	}
	for src, p := range by {
		p.Dsts = max(p.Dsts, len(dsts[src])) // at least: the same target can recur
		if p.Dsts > 1 {
			p.Dst, p.Dport = "", 0
		}
		sort.Slice(p.Sigs, func(i, j int) bool { return p.Sigs[i].N > p.Sigs[j].N })
		// hidden until it sends a new high alert after it was hidden
		if t, ok := hidden[p.ID]; ok && t >= p.Last {
			p.Hidden = true
		}
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Last > out[j].Last })
	return out
}

func (a *App) handleHighAlerts(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, a.highAlerts(r.Context()))
}

// POST /api/alerts/hide {id, hide}: hide a pinned alert, or show it again.
func (a *App) handleHideAlert(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		ID   string `json:"id"`
		Hide bool   `json:"hide"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || !strings.HasPrefix(req.ID, "src:") || len(req.ID) > 200 {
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

func (s *Store) purgeHidden() {
	s.db.Exec(`DELETE FROM alert_hidden WHERE ts < ?`, time.Now().Add(-2*pinFor).UnixMilli())
}
