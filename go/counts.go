package main

// Blocked and allowed connections per minute: the live graph (a point every 10
// seconds, the last 15 minutes) and the same graph for a longer period.

import (
	"context"
	"math"
	"time"
)

const (
	countStep   = 10 * time.Second
	countPoints = 91 // 15 minutes
)

// CountPoint is a rate per minute at a moment.
type CountPoint struct {
	TS    int64   `json:"ts"`
	Block float64 `json:"block"`
	Pass  float64 `json:"pass"`
}

// refillCounts rebuilds the live graph from the stored log, so a restart does
// not start it empty.
func (a *App) refillCounts(ctx context.Context, now time.Time) {
	const per = 6 // steps in a minute
	step := countStep.Milliseconds()
	end := now.UnixMilli() / step
	first := end - countPoints - per + 1
	block, pass := make([]float64, countPoints+per), make([]float64, countPoints+per)
	if rows, err := a.st.db.QueryContext(ctx, `SELECT ts/?, SUM(action='block'), SUM(action='pass') FROM fw WHERE ts>=? AND ts<? GROUP BY 1`, step, first*step, (end+1)*step); err == nil {
		defer rows.Close()
		for rows.Next() {
			var t int64
			var b, p float64
			if rows.Scan(&t, &b, &p) == nil && t >= first && t <= end {
				block[t-first], pass[t-first] = b, p
			}
		}
	}
	out := make([]CountPoint, 0, countPoints)
	for i := per; i < countPoints+per; i++ {
		c := CountPoint{TS: (first + int64(i)) * step}
		for k := i - per + 1; k <= i; k++ { // the minute up to here
			c.Block += block[k]
			c.Pass += pass[k]
		}
		out = append(out, c)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.counts = out
	// the seconds of the last minute, which the rate of now is counted from
	rows, err := a.st.db.QueryContext(ctx, `SELECT ts/1000, SUM(action='block'), SUM(action='pass') FROM fw WHERE ts>? AND ts<=? GROUP BY 1`, now.Add(-time.Minute).UnixMilli(), now.UnixMilli())
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var sec, b, p int64
		if rows.Scan(&sec, &b, &p) == nil && a.secStamp[sec%60] < sec {
			a.secStamp[sec%60], a.secBlock[sec%60], a.secPass[sec%60] = sec, b, p
		}
	}
}

// addCount adds the rate of now to the live graph, once per 10 seconds.
func (a *App) addCount(now time.Time) (CountPoint, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	ts := now.Truncate(countStep).UnixMilli()
	if n := len(a.counts); n > 0 && ts <= a.counts[n-1].TS {
		return CountPoint{}, false
	}
	b, p := a.perMinute()
	c := CountPoint{TS: ts, Block: float64(b), Pass: float64(p)}
	a.counts = append(a.counts, c)
	if n := len(a.counts); n > countPoints {
		a.counts = append([]CountPoint(nil), a.counts[n-countPoints:]...)
	}
	return c, true
}

// historyCounts is the graph of a longer period: the average per minute of
// every step of bucket seconds, from the first step with log lines on.
func (a *App) historyCounts(ctx context.Context, since int64, bucket int64, now time.Time, long bool) []CountPoint {
	out := []CountPoint{}
	q := `SELECT ts/?, SUM(action='block'), SUM(action='pass') FROM fw WHERE ts>=? GROUP BY 1 ORDER BY 1`
	if long {
		// up to here the totals are complete; the minutes after it are not in them
		now = time.UnixMilli(a.st.rolledUntil(now))
		q = `SELECT ts/?, SUM(CASE WHEN action='block' THEN n ELSE 0 END), SUM(CASE WHEN action='pass' THEN n ELSE 0 END) FROM fw_h WHERE ts>=? GROUP BY 1 ORDER BY 1`
	}
	step := bucket * 1000
	rows, err := a.st.db.QueryContext(ctx, q, step, since)
	if err != nil {
		return out
	}
	defer rows.Close()
	last := now.UnixMilli() / step
	if now.UnixMilli()-last*step < 60000 { // too short to tell the rate
		last--
	}
	fill := func(to int64) {
		for len(out) > 0 && out[len(out)-1].TS < to*step {
			out = append(out, CountPoint{TS: out[len(out)-1].TS + step})
		}
	}
	for rows.Next() {
		var t int64
		var b, p float64
		if rows.Scan(&t, &b, &p) != nil || t > last {
			continue
		}
		mins := float64(bucket) / 60
		if t == last { // this step is still running
			mins = math.Max(1, math.Min(mins, float64(now.UnixMilli()-t*step)/60000))
		}
		if len(out) == 0 {
			out = append(out, CountPoint{TS: t * step})
		}
		fill(t)
		c := &out[len(out)-1]
		c.Block, c.Pass = round2(b/mins), round2(p/mins)
	}
	fill(last)
	return out
}
