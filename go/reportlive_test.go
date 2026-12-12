package main

import (
	"testing"
	"time"
)

// "Live" in a full view shows the samples the dashboard shows, not the
// per-minute rows that reach the database a minute late.
func TestLiveRangeUsesTheSamplesInMemory(t *testing.T) {
	a, h := seedReportData(t)
	now := time.Now()
	a.mu.Lock()
	a.traffic["WAN"] = nil
	for i := 0; i < 30; i++ {
		a.traffic["WAN"] = append(a.traffic["WAN"], TrafficSample{TS: now.Add(time.Duration(i-30) * 2 * time.Second).UnixMilli(), In: 8e6, Out: 1e6})
	}
	a.clientSer = nil
	for i := 0; i < 10; i++ {
		a.clientSer = append(a.clientSer, ClientSample{TS: now.Add(time.Duration(i-10) * 6 * time.Second).UnixMilli(),
			Down: map[string]int64{"192.168.1.10": 5e6, "192.168.1.99": 1e6}, Up: map[string]int64{"192.168.1.10": 5e5}})
	}
	a.countries = []countryMinute{{ts: now.Truncate(time.Minute).UnixMilli(), bytes: map[string]int64{"JP": 12345}, blocks: map[string]int64{"JP": 3}}}
	a.mu.Unlock()

	r := panelJSON(t, h, "/api/panel?id=overview&range=15m")
	var speed *Chart
	for _, s := range r.Sections {
		if s.Chart != nil && s.Chart.ID == "internet" {
			speed = s.Chart
		}
	}
	if speed == nil || len(speed.T) != 30 || speed.Series[0].V[29] != 8e6 {
		t.Fatalf("live speed chart should be the 30 two-second samples, got %+v", speed)
	}
	r = panelJSON(t, h, "/api/panel?id=traffic&range=15m")
	for _, s := range r.Sections {
		if s.Chart != nil && s.Chart.ID == "download" {
			if len(s.Chart.T) != 10 || s.Chart.Series[0].Name != "Laptop" || s.Chart.Series[0].V[9] != 5e6 {
				t.Fatalf("live download chart: %d points, first series %+v", len(s.Chart.T), s.Chart.Series[0])
			}
			if last := s.Chart.Series[len(s.Chart.Series)-1]; last.Name != "WAN total" || last.V[9] != 8e6 {
				t.Fatalf("WAN line: %+v", last)
			}
		}
	}
	r = panelJSON(t, h, "/api/panel?id=map&range=15m")
	if tb := tableOf(r, "countries"); tb == nil || len(tb.Rows) == 0 || tb.Rows[0][0].N != "JP" {
		t.Fatalf("live countries should come from memory (JP), got %+v", tb)
	}
	// other ranges keep using the stored history
	r = panelJSON(t, h, "/api/panel?id=traffic&range=1h")
	for _, s := range r.Sections {
		if s.Chart != nil && s.Chart.ID == "download" && s.Chart.Step != 60000 {
			t.Fatalf("1 h should use per-minute history, step %d", s.Chart.Step)
		}
	}
}
