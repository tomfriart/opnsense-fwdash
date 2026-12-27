package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"
)

// High and medium alerts must stay visible in the long periods: their details
// used to go with the log after RETENTION_DAYS, while the counts stayed.
func TestHighAlertsOutliveTheLog(t *testing.T) {
	a := testApp(t)
	now := time.Now()
	add := func(days int, key, sev string) {
		a.st.AddAlert(Alert{TS: now.AddDate(0, 0, -days).UnixMilli(), Key: key, SID: 5, Sig: "sig", Sev: sev, Src: "203.0.113.5", Dst: "192.0.2.10"})
	}
	add(20, "h20", "High")
	add(20, "m20", "Med")
	add(20, "l20", "Low")
	add(1, "l1", "Low")
	add(500, "h500", "High") // older than everything fwdash keeps
	a.st.purge()
	got := map[string]int{}
	for _, x := range a.threatSet(t.Context(), now.AddDate(0, 0, -30).UnixMilli(), true).Alerts {
		got[x.Sev]++
	}
	if got["High"] != 1 || got["Med"] != 1 || got["Low"] != 1 {
		t.Fatalf("after the purge: %v, want one of each", got)
	}
	var n int
	a.st.db.QueryRow(`SELECT COUNT(*) FROM alerts`).Scan(&n)
	if n != 3 {
		t.Fatalf("%d alerts stored, want 3: the one of 500 days ago has to go", n)
	}
}

// A firewall under attack must not fill the disk: past the log only the newest are kept.
func TestOldAlertsAreCapped(t *testing.T) {
	a := testApp(t)
	old := time.Now().AddDate(0, 0, -20).UnixMilli()
	tx, _ := a.st.db.Begin()
	for i := range 30 {
		tx.Exec(`INSERT INTO alerts(ts,k,sid,sig,sev) VALUES(?,?,1,'s','Med')`, old+int64(i), fmt.Sprint("m", i))
	}
	tx.Exec(`INSERT INTO alerts(ts,k,sid,sig,sev) VALUES(?,'h',1,'s','High')`, old-1000)
	tx.Commit()
	a.st.purgeAlerts(time.Now(), 10)
	var med, high int
	var first int64
	a.st.db.QueryRow(`SELECT SUM(sev='Med'), SUM(sev='High') FROM alerts`).Scan(&med, &high)
	a.st.db.QueryRow(`SELECT MIN(ts) FROM alerts WHERE sev='Med'`).Scan(&first)
	if med != 10 || high != 1 || first != old+20 {
		t.Fatalf("medium %d (want the newest 10), high %d (want 1), oldest %d", med, high, first-old)
	}
}

// Many medium alerts must not push the high ones out of the list.
func TestMediumAlertsDoNotPushOutHigh(t *testing.T) {
	a := testApp(t)
	now := time.Now()
	tx, _ := a.st.db.Begin()
	for i := range threatListHigh + 50 {
		tx.Exec(`INSERT INTO alerts(ts,k,sid,sig,sev) VALUES(?,?,1,'s','Med')`, now.Add(-time.Minute).UnixMilli()+int64(i), fmt.Sprint("m", i))
	}
	tx.Exec(`INSERT INTO alerts(ts,k,sid,sig,sev) VALUES(?,'h',2,'s','High')`, now.Add(-20*time.Hour).UnixMilli())
	tx.Commit()
	high := 0
	for _, x := range a.threatSet(t.Context(), now.Add(-24*time.Hour).UnixMilli(), false).Alerts {
		if x.Sev == "High" {
			high++
		}
	}
	if high != 1 {
		t.Fatalf("%d high alerts listed, want 1", high)
	}
}

// Of alerts from before the details were kept only the totals per hour are left:
// the page lists those per signature, without counting anything twice.
func TestThreatsWithOnlyTotals(t *testing.T) {
	a := testApp(t)
	now := time.Now()
	hour := func(days int) int64 { return now.AddDate(0, 0, -days).UnixMilli() / hourMS * hourMS }
	tot := func(ts int64, sid int, sev string, n int) {
		a.st.db.Exec(`INSERT INTO alerts_h VALUES(?,?,?,?)`, ts, sid, sev, n)
	}
	tot(hour(20), 7, "High", 2)
	tot(hour(18), 7, "High", 3)
	tot(hour(18), 8, "Low", 900)
	tot(hour(2), 7, "High", 1) // this one still has its details
	tot(hour(15), 9, "Med", 4)
	a.st.AddAlert(Alert{TS: hour(2) + 1000, Key: "h", SID: 7, Sig: "Known name", Sev: "High", Src: "203.0.113.5"})
	a.SetMuted(9, "muted", true)

	rec := httptest.NewRecorder()
	a.handleHistory(rec, httptest.NewRequest("GET", "/api/history?range=30d", nil))
	var out struct {
		AlertCounts map[string]int `json:"alertCounts"`
		Alerts      []Alert        `json:"alerts"`
		AlertsGone  []goneAlert    `json:"alertsGone"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.AlertsGone) != 1 || out.AlertsGone[0] != (goneAlert{SID: 7, Sig: "Known name", Sev: "High", N: 5, TS: hour(18)}) {
		t.Fatalf("only totals: %+v", out.AlertsGone)
	}
	if g := a.goneAlerts(t.Context(), hour(3), hour(2)+500); len(g) != 0 { // a range that ends in the middle of the hour
		t.Fatalf("stored alerts taken for gone: %+v", g)
	}
	if out.AlertCounts["High"] != out.AlertsGone[0].N+len(out.Alerts) {
		t.Fatalf("%d high counted, %d + %d listed", out.AlertCounts["High"], out.AlertsGone[0].N, len(out.Alerts))
	}
}
