package main

import (
	"context"
	"testing"
	"time"
)

func TestThreatCountsAndPinnedSenders(t *testing.T) {
	a := testApp(t)
	now := time.Now()
	add := func(ago time.Duration, key, src, sev, action string, sid int, dst string) {
		a.st.AddAlert(Alert{TS: now.Add(-ago).UnixMilli(), Key: key, SID: sid, Sig: "sig" + key, Sev: sev, Src: src, Dst: dst, Action: action})
	}
	for i := 0; i < 300; i++ { // a burst of low alerts
		add(time.Minute, "low"+string(rune('a'+i%26))+string(rune('a'+i/26)), "198.51.100.1", "Low", "allowed", 1, "10.0.0.1")
	}
	add(2*time.Minute, "h1", "203.0.113.5", "High", "blocked", 10, "10.0.0.2")
	add(3*time.Minute, "h2", "203.0.113.5", "High", "blocked", 11, "10.0.0.3")
	add(4*time.Minute, "h3", "203.0.113.5", "High", "allowed", 11, "10.0.0.3")
	add(30*time.Minute, "m1", "203.0.113.9", "Med", "blocked", 20, "10.0.0.2")
	add(5*time.Hour, "h4", "203.0.113.7", "High", "blocked", 12, "10.0.0.2")
	ctx := context.Background()
	c, err := a.countThreats(ctx, now.Add(-time.Hour).UnixMilli(), false)
	if err != nil || c["Low"] != 300 || c["High"] != 3 || c["Med"] != 1 {
		t.Fatalf("counts %v %v", c, err)
	}
	set := a.threatSet(ctx, now.Add(-time.Hour).UnixMilli(), false)
	if len(set.Alerts) != 204 {
		t.Fatalf("list: %d (low capped at 200, all medium and high kept)", len(set.Alerts))
	}
	pins := a.highAlerts(ctx)
	if len(pins) != 2 || pins[0].Src != "203.0.113.5" || pins[0].N != 3 || len(pins[0].Sigs) != 2 || pins[0].Sigs[0].SID != 11 || pins[0].Detected != 1 || pins[0].Dsts != 2 {
		t.Fatalf("pins: %+v", pins)
	}
	// hide the sender: hidden until it sends a new high alert
	a.st.db.Exec(`INSERT INTO alert_hidden(k, ts) VALUES(?, ?)`, "src:203.0.113.5", now.UnixMilli())
	if p := a.highAlerts(ctx); !p[0].Hidden {
		t.Fatal("not hidden")
	}
	add(-time.Second, "h5", "203.0.113.5", "High", "blocked", 13, "10.0.0.2")
	for _, p := range a.highAlerts(ctx) {
		if p.Src == "203.0.113.5" && p.Hidden {
			t.Fatal("a new alert after hiding should show the sender again")
		}
	}
}
