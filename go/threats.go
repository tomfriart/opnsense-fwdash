package main

// Threat counts and lists come from the database, not from the short buffer
// of recent alerts (alertRing), so a burst of low-severity alerts can't hide
// medium and high ones or cap the counts.

import (
	"context"
	"net/http"
	"sort"
	"time"
)

const (
	threatListHigh = 500 // medium and high alerts in a list
	threatListLow  = 200 // newest low alerts in a list
)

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

// threatSet lists every medium and high alert of the range (up to 500) and
// the newest low ones (up to 200), with the exact counts.
func (a *App) threatSet(ctx context.Context, since int64, long bool) ThreatSet {
	set := ThreatSet{From: since, To: time.Now().UnixMilli()}
	set.Counts, _ = a.countThreats(ctx, since, long)
	if set.Counts == nil {
		set.Counts = map[string]int{"High": 0, "Med": 0, "Low": 0}
	}
	m := a.mutedSQL()
	hi := a.queryAlerts(ctx, `WHERE ts>=? AND sev<>'Low'`+m+` ORDER BY ts DESC LIMIT ?`, since, threatListHigh)
	lo := a.queryAlerts(ctx, `WHERE ts>=? AND sev='Low'`+m+` ORDER BY ts DESC LIMIT ?`, since, threatListLow)
	set.Alerts = append(hi, lo...)
	sort.SliceStable(set.Alerts, func(i, j int) bool { return set.Alerts[i].TS < set.Alerts[j].TS })
	return set
}

// GET /api/threats?range=live|1h|24h|... ("live" = the last hour)
func (a *App) handleThreats(w http.ResponseWriter, r *http.Request) {
	rng := r.URL.Query().Get("range")
	dur := time.Hour
	if rng != "" && rng != "live" {
		dur, _ = rangeOf(rng)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	writeJSON(w, a.threatSet(ctx, time.Now().Add(-dur).UnixMilli(), isLongRange(rng)))
}
