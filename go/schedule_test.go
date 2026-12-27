package main

import (
	"path/filepath"
	"testing"
	"time"
)

func TestScheduleWindows(t *testing.T) {
	bxl, err := time.LoadLocation("Europe/Brussels")
	if err != nil {
		t.Fatal(err)
	}
	at := func(s string) time.Time {
		v, err := time.ParseInLocation("2006-01-02 15:04", s, bxl)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	// school nights: Sunday to Thursday evening, until the next morning
	night := PauseSchedule{Days: []int{0, 1, 2, 3, 4}, From: "21:00", To: "07:00", Enabled: true}
	// 2026-12-07 is a Monday
	cases := []struct {
		s    PauseSchedule
		when string
		on   bool
		end  string
	}{
		{night, "2026-12-07 20:59", false, ""},
		{night, "2026-12-07 21:00", true, "2026-12-08 07:00"},
		{night, "2026-12-08 06:59", true, "2026-12-08 07:00"}, // started Monday evening
		{night, "2026-12-08 07:00", false, ""},
		{night, "2026-12-11 23:00", false, ""},                // Friday evening: free
		{night, "2026-12-12 06:00", false, ""},                // Saturday morning: Friday did not start one
		{night, "2026-12-07 06:00", true, "2026-12-07 07:00"}, // Monday morning: started Sunday
		// same-day window
		{PauseSchedule{Days: []int{6}, From: "12:00", To: "13:30", Enabled: true}, "2026-12-12 13:00", true, "2026-12-12 13:30"},
		{PauseSchedule{Days: []int{6}, From: "12:00", To: "13:30", Enabled: false}, "2026-12-12 13:00", false, ""},
		// the night summer time ends (2026-10-25, 03:00 -> 02:00): still ends at 07:00 local
		{PauseSchedule{Days: []int{6}, From: "22:00", To: "07:00", Enabled: true}, "2026-10-25 06:30", true, "2026-10-25 07:00"},
	}
	for _, c := range cases {
		on, end := c.s.activeAt(at(c.when))
		if on != c.on || (on && !end.Equal(at(c.end))) {
			t.Errorf("%v at %s: got %v until %v, want %v until %s", c.s.Days, c.when, on, end, c.on, c.end)
		}
	}
}

func newTestApp(t *testing.T) (*App, *Store) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "t.db"), 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeStore(t, st) })
	a := NewApp(&OPN{}, NewGeo(t.TempDir()), st, NewHub())
	a.notif = NewNotifier(st, NewHub())
	cfg := a.notif.Settings()
	cfg.QuietOff = true
	a.notif.Save(cfg)
	a.loadMore()
	return a, st
}

func TestScheduledNowFollowsLeaseAndSkip(t *testing.T) {
	a, _ := newTestApp(t)
	now := time.Date(2026, 12, 7, 22, 0, 0, 0, time.Local) // a Monday
	a.more.Schedules = []PauseSchedule{{ID: "s1", MAC: "aa:bb:cc:dd:ee:01", IP: "192.168.1.50", Days: []int{1}, From: "21:00", To: "07:00", Enabled: true}}
	a.leases = []Lease{{MAC: "aa:bb:cc:dd:ee:01", IP: "192.168.1.77"}} // the device got a new address
	got := a.scheduledNow(now)
	if _, ok := got["192.168.1.77"]; !ok || len(got) != 1 {
		t.Fatalf("want the current lease address paused, got %v", got)
	}
	a.more.SchedSkip["s1"] = got["192.168.1.77"] // "allow until it ends"
	if got := a.scheduledNow(now); len(got) != 0 {
		t.Fatalf("skipped window still blocks: %v", got)
	}
	if got := a.scheduledNow(now.Add(24 * time.Hour)); len(got) != 0 {
		t.Fatalf("Tuesday evening is not in the schedule: %v", got)
	}
}

func TestWatchedDevice(t *testing.T) {
	a, st := newTestApp(t)
	mac := "aa:bb:cc:dd:ee:02"
	a.more.Watch[mac] = true
	a.devices = map[string]Device{mac: {MAC: mac, IP: "192.168.1.60", Name: "nas"}}
	t0 := time.Date(2026, 12, 7, 10, 0, 0, 0, time.Local)

	a.present = map[string]bool{mac: true}
	a.checkWatch(true, t0)
	a.present = map[string]bool{}
	a.checkWatch(false, t0.Add(10*time.Minute)) // ARP could not be read: no conclusion
	a.checkWatch(true, t0.Add(11*time.Minute))  // missing since now
	a.checkWatch(true, t0.Add(13*time.Minute))  // 2 min: within the grace time
	if c := st.CountNotifications(); c != 0 {
		t.Fatalf("offline too early: %d", c)
	}
	a.checkWatch(true, t0.Add(14*time.Minute))
	a.checkWatch(true, t0.Add(15*time.Minute)) // only once
	if c := st.CountNotifications(); c != 1 {
		t.Fatalf("want 1 offline notification, got %d", c)
	}
	a.present = map[string]bool{mac: true}
	a.checkWatch(true, t0.Add(20*time.Minute))
	if c := st.CountNotifications(); c != 2 {
		t.Fatalf("want a back-online notification, got %d", c)
	}
	// a short blip below the grace time says nothing
	a.present = map[string]bool{}
	a.checkWatch(true, t0.Add(30*time.Minute))
	a.present = map[string]bool{mac: true}
	a.checkWatch(true, t0.Add(31*time.Minute))
	if c := st.CountNotifications(); c != 2 {
		t.Fatalf("blip notified: %d", c)
	}
}
