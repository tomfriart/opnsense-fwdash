package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"
)

func TestThreatCountsAndList(t *testing.T) {
	a, st := newTestApp(t)
	now := time.Now().UnixMilli()
	add := func(key string, ts int64, sid int, sev string) {
		st.AddAlert(Alert{TS: ts, Key: key, SID: sid, Sig: "sig " + sev, Sev: sev})
	}
	for i := 0; i < 300; i++ {
		add(fmt.Sprint("low", i), now-int64(i)*1000, 1, "Low")
	}
	add("h1", now-50*60*1000, 2, "High") // older than all 300 low ones
	add("h2", now-10*60*1000, 2, "High")
	add("m1", now-20*60*1000, 3, "Med")
	add("old", now-2*3600*1000, 2, "High")
	ctx := context.Background()

	set := a.threatSet(ctx, now-3600*1000, false)
	if set.Counts["High"] != 2 || set.Counts["Med"] != 1 || set.Counts["Low"] != 300 {
		t.Fatalf("counts %v", set.Counts)
	}
	if len(set.Alerts) != 3+threatListLow {
		t.Fatalf("want 3 medium/high + %d low, got %d", threatListLow, len(set.Alerts))
	}
	for i := 1; i < len(set.Alerts); i++ {
		if set.Alerts[i].TS < set.Alerts[i-1].TS {
			t.Fatal("not oldest first")
		}
	}
	if set.Alerts[0].Sev != "High" {
		t.Fatalf("the oldest high alert was pushed out: %+v", set.Alerts[0])
	}

	// the live KPI counts from the database, not from the 200-alert buffer
	if err := a.recountThreats(ctx); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	k := a.kpi()
	a.mu.Unlock()
	if k.High1h != 2 || k.Threats1h != 3 || k.Low1h != 300 {
		t.Fatalf("kpi %+v", k)
	}

	// muted signatures are left out of counts and list
	a.SetMuted(2, "sig High", true)
	set = a.threatSet(ctx, now-3600*1000, false)
	if set.Counts["High"] != 0 || len(set.Alerts) != 1+threatListLow {
		t.Fatalf("muted still counted: %v, %d alerts", set.Counts, len(set.Alerts))
	}

	w := httptest.NewRecorder()
	a.handleThreats(w, httptest.NewRequest("GET", "/api/threats?range=live", nil))
	var got ThreatSet
	json.Unmarshal(w.Body.Bytes(), &got)
	if w.Code != 200 || got.Counts["Med"] != 1 {
		t.Fatalf("handler: %d %s", w.Code, w.Body.String()[:min(200, w.Body.Len())])
	}
}
