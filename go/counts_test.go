package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"
)

func addFwRow(t *testing.T, st *Store, e FwEvent) {
	t.Helper()
	if _, err := st.db.Exec(`INSERT INTO fw VALUES(?,?,?,?,?,?,?,?,?,?,?)`, e.TS, e.Action, e.Iface, e.Dir, e.Proto, e.Src, e.Sport, e.Dst, e.Dport, e.Rule, e.CC); err != nil {
		t.Fatal(err)
	}
}

// The live graph: blocked and allowed per minute, one point per 10 seconds.
func TestCountsFromStoredEvents(t *testing.T) {
	a, st := newTestApp(t)
	now := time.Now().Truncate(10 * time.Second)
	for i := 0; i < 6; i++ { // one minute with 6 blocks and 3 passes, 5 minutes ago
		at := now.Add(-5 * time.Minute).Add(time.Duration(i) * 10 * time.Second).UnixMilli()
		addFwRow(t, st, FwEvent{TS: at, Action: "block", Src: "203.0.113.5"})
		if i%2 == 0 {
			addFwRow(t, st, FwEvent{TS: at, Action: "pass", Src: "192.168.1.5"})
		}
	}
	a.refillCounts(context.Background(), now)
	if len(a.counts) != countPoints {
		t.Fatalf("%d points", len(a.counts))
	}
	var top CountPoint
	for i, c := range a.counts {
		if i > 0 && c.TS-a.counts[i-1].TS != 10_000 {
			t.Fatalf("points %d ms apart", c.TS-a.counts[i-1].TS)
		}
		if c.Block > top.Block {
			top = c
		}
	}
	if top.Block != 6 || top.Pass != 3 {
		t.Fatalf("busiest minute %+v, want 6 blocked and 3 allowed", top)
	}
	if l := a.counts[len(a.counts)-1]; l.Block != 0 {
		t.Fatalf("now: %+v", l)
	}
}

func TestCountsGrowLive(t *testing.T) {
	a, _ := newTestApp(t)
	now := time.Now().Truncate(10 * time.Second)
	a.refillCounts(context.Background(), now)
	a.onFw([]byte(`{"action":"block","dir":"in","interface":"wan","src":"203.0.113.5","dst":"192.0.2.1","protoname":"tcp","dstport":"22","__digest__":"d1","__timestamp__":"` + now.Format("2006-01-02T15:04:05") + `"}`))
	if _, ok := a.addCount(now.Add(3 * time.Second)); ok {
		t.Fatal("a point within 10 seconds of the last one")
	}
	c, ok := a.addCount(now.Add(10 * time.Second))
	if !ok || c.Block != 1 || len(a.counts) != countPoints || a.counts[len(a.counts)-1] != c {
		t.Fatalf("%+v %v, %d points", c, ok, len(a.counts))
	}
	b, err := a.SnapshotJSON()
	var s struct{ Counts []CountPoint }
	if err != nil || json.Unmarshal(b, &s) != nil || len(s.Counts) != countPoints {
		t.Fatalf("snapshot: %v, %d points", err, len(s.Counts))
	}
}

// The same graph for a longer period: per minute, averaged over each step, with
// the quiet steps in it.
func TestHistoryCounts(t *testing.T) {
	a, st := newTestApp(t)
	hour := time.Now().Truncate(time.Hour).Add(-3 * time.Hour)
	for i := 0; i < 120; i++ {
		addFwRow(t, st, FwEvent{TS: hour.Add(time.Duration(i) * time.Second).UnixMilli(), Action: "block", Src: "203.0.113.5", Rule: "r", CC: "RU"})
	}
	addFwRow(t, st, FwEvent{TS: hour.Add(2 * time.Hour).UnixMilli(), Action: "pass", Src: "192.168.1.5", Rule: "r", CC: "BE"})
	st.rollup(time.Now())
	get := func(rng string) []CountPoint {
		rec := httptest.NewRecorder()
		a.handleHistory(rec, httptest.NewRequest("GET", "/api/history?range="+rng, nil))
		var o struct{ Counts []CountPoint }
		if err := json.Unmarshal(rec.Body.Bytes(), &o); err != nil {
			t.Fatal(err)
		}
		return o.Counts
	}
	if c := get("24h"); len(c) < 3 || c[0].Block != 2 || c[0].Pass != 0 { // steps of an hour
		t.Fatalf("24 hours: %+v", c)
	}
	at := func(d time.Duration) []CountPoint {
		return a.historyCounts(context.Background(), hour.UnixMilli(), 3600, hour.Add(3*time.Hour+d), false)
	}
	if c := at(30 * time.Second); len(c) != 3 {
		t.Fatalf("an hour that just started has no rate yet: %+v", c)
	}
	c := at(20 * time.Minute)
	if len(c) != 4 {
		t.Fatalf("with the running hour: %+v", c)
	}
	quiet := 0
	for i, p := range c {
		if i > 0 && p.TS-c[i-1].TS != 3600_000 {
			t.Fatal("a quiet step is missing")
		}
		if p.Block == 0 && p.Pass == 0 {
			quiet++
		}
	}
	if quiet != 2 { // the second hour, and the running one
		t.Fatalf("%d quiet steps", quiet)
	}
	if c := get("1h"); len(c) != 0 && c[0].Block != 0 {
		t.Fatalf("1 hour: %+v", c)
	}
	if err := a.st.rollupSpan(hour.Add(-time.Hour).UnixMilli(), time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if c := get("30d"); len(c) == 0 || c[0].Block <= 0 {
		t.Fatalf("30 days: %+v", c)
	}
}

// "Most blocked" shows ten senders, ports and rules, in the live view and in the long periods.
func TestTopsShowTen(t *testing.T) {
	a, st := newTestApp(t)
	now := time.Now()
	for i := 0; i < 12; i++ {
		addFwRow(t, st, FwEvent{TS: now.Add(-3 * time.Hour).UnixMilli(), Action: "block", Src: fmt.Sprintf("203.0.113.%d", i+1), Dport: 1000 + i, Rule: fmt.Sprintf("rule %d", i), CC: "RU"})
	}
	st.db.Exec(`INSERT INTO traffic VALUES(?,?,?,?)`, now.Add(-3*time.Hour).UnixMilli(), "WAN", 1000, 500) // the hourly totals start at the oldest measurement
	st.rollup(now)
	for _, rng := range []string{"24h", "30d"} {
		rec := httptest.NewRecorder()
		a.handleHistory(rec, httptest.NewRequest("GET", "/api/history?only=tops&range="+rng, nil))
		var out struct{ TopSources, TopPorts, TopRules []TopItem }
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if len(out.TopSources) != 10 || len(out.TopPorts) != 10 || len(out.TopRules) != 10 {
			t.Errorf("%s: %d senders, %d ports, %d rules", rng, len(out.TopSources), len(out.TopPorts), len(out.TopRules))
		}
	}
}
