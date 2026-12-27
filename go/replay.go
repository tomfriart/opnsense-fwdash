package main

// The map as a film: what was blocked, and the threats, per country in short steps.

import (
	"context"
	"net/http"
	"strconv"
	"time"
)

const replaySteps = 300 // about ten a second, for half a minute

// replayStep gives the length of a step: a round time, for at most replaySteps steps.
func replayStep(span time.Duration, hourly bool) time.Duration {
	sizes := []time.Duration{15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute, 10 * time.Minute, 15 * time.Minute, 30 * time.Minute}
	if hourly {
		sizes = nil
	}
	for _, s := range append(sizes, time.Hour, 2*time.Hour, 3*time.Hour, 6*time.Hour, 12*time.Hour, 24*time.Hour) {
		if span <= s*replaySteps {
			return s
		}
	}
	return 48 * time.Hour
}

type replayFrame map[string]int64 // country -> how many

// It reads a day of the log: one at a time, so that a few open pages do not keep the
// database from writing, and the answer is kept for a minute.
var (
	replayTurn = make(chan struct{}, 1)
	replayKept = struct {
		app  *App
		what string
		at   time.Time
		out  map[string]any
	}{}
)

// GET /api/replay?range=24h, or ?from=…&to=… (ms)
func (a *App) handleReplay(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	now := time.Now().UnixMilli()
	from, _ := strconv.ParseInt(q.Get("from"), 10, 64)
	to, _ := strconv.ParseInt(q.Get("to"), 10, 64)
	if from <= 0 || to <= from {
		dur, _ := rangeOf(q.Get("range"))
		from, to = now-dur.Milliseconds(), now
	}
	to = min(to, now)
	from = max(from, to-400*24*3600*1000)
	if from >= to {
		jsonErr(w, 400, "that period has not been yet")
		return
	}
	span := time.Duration(to-from) * time.Millisecond
	// the log itself, or past a day (and for what the log no longer has) the totals per hour
	hourly := span > 25*time.Hour || from < now-a.st.retention.Milliseconds()
	step := replayStep(span, hourly).Milliseconds()
	from = from / step * step
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	select {
	case replayTurn <- struct{}{}:
		defer func() { <-replayTurn }()
	case <-ctx.Done():
		jsonErr(w, 503, "the database is busy, try again in a moment")
		return
	}
	if replayKept.app == a && replayKept.what == r.URL.RawQuery && time.Since(replayKept.at) < time.Minute {
		writeJSON(w, replayKept.out)
		return
	}
	n := int((to - from + step - 1) / step)
	blocks, threats := make([]replayFrame, n), make([]replayFrame, n)
	fill := func(into []replayFrame, query string) error {
		rows, err := a.st.db.QueryContext(ctx, query, from, step, from, to)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var i int
			var cc string
			var c int64
			if err := rows.Scan(&i, &cc, &c); err != nil {
				return err
			}
			if i < 0 || i >= n {
				continue
			}
			if into[i] == nil {
				into[i] = replayFrame{}
			}
			into[i][cc] += c
		}
		return rows.Err()
	}
	bq := `SELECT (ts-?)/? i, cc, COUNT(*) FROM fw WHERE ts>=? AND ts<? AND action='block' AND cc<>'' AND cc<>'LAN' GROUP BY i, cc`
	if hourly {
		bq = `SELECT (ts-?)/? i, cc, SUM(n) FROM fw_h WHERE ts>=? AND ts<? AND action='block' AND cc<>'' AND cc<>'LAN' GROUP BY i, cc`
	}
	err := fill(blocks, bq)
	if err == nil {
		err = fill(threats, `SELECT (ts-?)/? i, cc, COUNT(*) FROM alerts WHERE ts>=? AND ts<? AND sev<>'Low' AND cc<>'' AND cc<>'LAN' GROUP BY i, cc`)
	}
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	replayKept.app, replayKept.what, replayKept.at = a, r.URL.RawQuery, time.Now()
	replayKept.out = map[string]any{"from": from, "to": to, "step": step, "blocks": blocks, "threats": threats}
	writeJSON(w, replayKept.out)
}
