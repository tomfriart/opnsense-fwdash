package main

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

type historyAnswer struct {
	KPI        map[string]int64
	TopSources []TopItem
	TopPorts   []TopItem
	TopRules   []TopItem
	Geo        []CountryStat
	Counts     []CountPoint
}

func historyOf(t *testing.T, a *App, rng string) (h historyAnswer) {
	t.Helper()
	rec := httptest.NewRecorder()
	a.handleHistory(rec, httptest.NewRequest("GET", "/api/history?range="+rng, nil))
	if err := json.Unmarshal(rec.Body.Bytes(), &h); err != nil {
		t.Fatal(err)
	}
	return h
}

// A day and a week come from the totals per hour: counting every log line of a
// busy firewall again would take minutes.
func TestDayAndWeekComeFromTheTotals(t *testing.T) {
	a, st := newTestApp(t)
	now := time.Now()
	add := func(age time.Duration, src string, port, n int) {
		for i := 0; i < n; i++ {
			addFwRow(t, st, FwEvent{TS: now.Add(-age).UnixMilli() + int64(i), Action: "block", Src: src, Dst: "192.0.2.1", Dport: port, Proto: "tcp", Rule: "Geo block", CC: "RU"})
		}
	}
	add(5*time.Hour, "203.0.113.5", 22, 7)
	add(30*time.Hour, "203.0.113.30", 23, 9)
	st.rollup(now)
	st.db.Exec(`DELETE FROM fw`)

	day, week := historyOf(t, a, "24h"), historyOf(t, a, "7d")
	if day.KPI["blocks"] != 7 || week.KPI["blocks"] != 16 {
		t.Errorf("blocked: %d in a day, %d in a week", day.KPI["blocks"], week.KPI["blocks"])
	}
	if len(day.TopSources) != 1 || day.TopSources[0].Label != "203.0.113.5" || len(day.TopPorts) != 1 || day.TopPorts[0].Label != "22" || len(day.TopRules) != 1 || day.TopRules[0].N != 7 {
		t.Errorf("a day: %+v %+v %+v", day.TopSources, day.TopPorts, day.TopRules)
	}
	if len(week.TopSources) != 2 || week.TopSources[0].Label != "203.0.113.30" || len(week.TopPorts) != 2 {
		t.Errorf("a week: %+v %+v", week.TopSources, week.TopPorts)
	}
	if len(day.Geo) != 1 || day.Geo[0].Blocks != 7 || len(day.Counts) == 0 {
		t.Errorf("a day: %+v %+v", day.Geo, day.Counts)
	}
}

// An installation from before the lists per hour gets them from the log it has.
func TestListsPerHourAreFilledOnce(t *testing.T) {
	a, st := newTestApp(t)
	now := time.Now()
	st.SetSetting("rolledUntil", strconv.FormatInt(now.UnixMilli(), 10))
	addFwRow(t, st, FwEvent{TS: now.Add(-50 * time.Hour).UnixMilli(), Action: "block", Src: "203.0.113.5", Dport: 22, Rule: "r", CC: "RU"})
	st.rollup(now)
	if h := historyOf(t, a, "7d"); len(h.TopSources) != 1 || len(h.TopPorts) != 1 {
		t.Fatalf("%+v %+v", h.TopSources, h.TopPorts)
	}
}

// The totals are up to ten minutes old: the rate of the running hour counts
// the minutes they cover, or the graph would dip at the end.
func TestRunningHourHasNoDip(t *testing.T) {
	a, st := newTestApp(t)
	hour := time.Now().Truncate(time.Hour).Add(-2 * time.Hour)
	for m := 0; m < 80; m++ {
		addFwRow(t, st, FwEvent{TS: hour.Add(time.Duration(m)*time.Minute + time.Second).UnixMilli(), Action: "block", Src: "203.0.113.5", Rule: "r", CC: "RU"})
	}
	st.rollup(hour.Add(80 * time.Minute))
	c := a.historyCounts(context.Background(), hour.UnixMilli(), 3600, hour.Add(89*time.Minute), true)
	if len(c) != 2 || c[0].Block != 1 || c[1].Block != 1 {
		t.Fatalf("%+v", c)
	}
}

// After a restart the numbers per minute go on where they were: the graph would
// drop to nothing for a minute otherwise.
func TestRestartKeepsTheRate(t *testing.T) {
	a, st := newTestApp(t)
	now := time.Now()
	for i := 1; i <= 30; i++ {
		addFwRow(t, st, FwEvent{TS: now.Add(-time.Duration(i) * time.Second).UnixMilli(), Action: "block", Src: "203.0.113.5", Rule: "r", CC: "RU"})
	}
	addFwRow(t, st, FwEvent{TS: now.Add(-90 * time.Second).UnixMilli(), Action: "block", Src: "203.0.113.5", Rule: "r", CC: "RU"})
	a.refillCounts(context.Background(), now)
	if b, p := a.perMinute(); b < 29 || b > 30 || p != 0 {
		t.Fatalf("%d blocked, %d allowed", b, p)
	}
}

func TestRollup(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "t.db"), 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeStore(t, st) })
	now := time.Now()
	h := now.Add(-2 * time.Hour).UnixMilli()
	for i := 0; i < 5; i++ {
		st.db.Exec(`INSERT INTO fw VALUES(?,?,?,?,?,?,?,?,?,?,?)`, h+int64(i), "block", "WAN", "in", "TCP", "198.51.100.7", 1234, "203.0.113.1", 22, "deny unwanted countries", "NL")
	}
	// an outbound block: the remote side is the destination
	st.db.Exec(`INSERT INTO fw VALUES(?,?,?,?,?,?,?,?,?,?,?)`, h, "block", "LAN", "out", "TCP", "192.168.1.5", 5555, "198.51.100.9", 443, "r", "US")
	st.db.Exec(`INSERT INTO fw VALUES(?,?,?,?,?,?,?,?,?,?,?)`, h, "pass", "LAN", "out", "TCP", "192.168.1.5", 5556, "198.51.100.9", 443, "p", "US")
	st.db.Exec(`INSERT INTO traffic VALUES(?,?,?,?)`, h, "WAN", 100, 50)
	st.db.Exec(`INSERT INTO traffic VALUES(?,?,?,?)`, h+60000, "WAN", 100, 50)
	st.rollup(now)
	var n, bin int64
	st.db.QueryRow(`SELECT SUM(n) FROM fw_h WHERE action='block'`).Scan(&n)
	st.db.QueryRow(`SELECT SUM(bin) FROM traffic_h`).Scan(&bin)
	if n != 6 || bin != 200 {
		t.Fatalf("hourly rollup: blocks %d (want 6), bytes in %d (want 200)", n, bin)
	}
	var remote string
	st.db.QueryRow(`SELECT remote FROM fw_src_d WHERE cc='US'`).Scan(&remote)
	if remote != "198.51.100.9" {
		t.Fatalf("outbound block remote = %q", remote)
	}
	// a second run must not double count
	st.rollup(now.Add(time.Minute))
	st.db.QueryRow(`SELECT SUM(n) FROM fw_h WHERE action='block'`).Scan(&n)
	var src int64
	st.db.QueryRow(`SELECT SUM(n) FROM fw_src_d`).Scan(&src)
	if n != 6 || src != 6 {
		t.Fatalf("after a second run: blocks %d, per-address %d (want 6, 6)", n, src)
	}
}
