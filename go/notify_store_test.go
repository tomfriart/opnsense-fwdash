package main

import (
	"path/filepath"
	"testing"
	"time"
)

func TestNotificationPagingDeleteKeep(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "t.db"), 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i := 0; i < 45; i++ {
		st.AddNotification(Notification{TS: now.Add(time.Duration(i-45) * time.Minute).UnixMilli(), Kind: "x", Title: "n"})
	}
	old := st.AddNotification(Notification{TS: now.Add(-40 * 24 * time.Hour).UnixMilli(), Kind: "x", Title: "old"})
	_ = old
	p1 := st.Notifications(0, 30)
	p2 := st.Notifications(p1[len(p1)-1].ID, 30)
	if len(p1) != 30 || len(p2) != 16 || p2[0].ID >= p1[29].ID {
		t.Fatalf("paging: %d + %d", len(p1), len(p2))
	}
	if err := st.DeleteNotifications(p1[1].ID); err != nil || st.CountNotifications() != 45 {
		t.Fatalf("delete one: %v %d", err, st.CountNotifications())
	}
	st.SetNotifKeep(30) // raising keeps everything
	if st.CountNotifications() != 45 {
		t.Fatal("raising retention deleted rows")
	}
	st.SetNotifKeep(1) // lowering purges the 40-day-old one at once
	if st.CountNotifications() != 44 {
		t.Fatalf("lowering retention: %d left", st.CountNotifications())
	}
	st.DeleteNotifications(0)
	if st.CountNotifications() != 0 {
		t.Fatal("clear all failed")
	}
}

func TestQuietOff(t *testing.T) {
	cfg := defaultNotify()
	at := time.Date(2026, 1, 1, 2, 0, 0, 0, time.Local)
	if !inQuiet(cfg, at) {
		t.Fatal("02:00 should be quiet by default")
	}
	cfg.QuietOff = true
	if inQuiet(cfg, at) {
		t.Fatal("quiet hours switched off but still quiet")
	}
}

func TestRecentlyNotifiedSurvivesRestart(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "t.db"), 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	n := NewNotifier(st, NewHub())
	n.Fire("cert_expiry", "k1", "Certificate renewal failed", "x expires soon", false)
	n2 := NewNotifier(st, NewHub()) // a restart: fresh in-memory cooldown
	n2.Fire("cert_expiry", "k1", "Certificate renewal failed", "x expires soon", false)
	if c := st.CountNotifications(); c != 1 {
		t.Fatalf("sent %d times across a restart", c)
	}
	n2.Fire("cert_expiry", "k2", "Certificate renewal failed", "another cert", false)
	if c := st.CountNotifications(); c != 2 {
		t.Fatalf("a different alert was suppressed: %d", c)
	}
}

func TestValidNtfy(t *testing.T) {
	for s, want := range map[string]bool{
		"https://ntfy.sh/my-topic_1":         true,
		"http://192.168.1.20:8080/alerts":    true,
		"https://user:pw@ntfy.example/topic": true,
		"https://ntfy.sh/":                   false,
		"https://ntfy.sh/a/b":                false,
		"https://ntfy.sh/topic?x=1":          false,
		"http://127.0.0.1:8080/api":          false,
		"http://localhost/topic":             false,
		"http://169.254.169.254/latest":      false,
		"ftp://ntfy.sh/topic":                false,
		"http://[::1]/topic":                 false,
	} {
		if validNtfy(s) != want {
			t.Errorf("validNtfy(%q) = %v, want %v", s, !want, want)
		}
	}
}
