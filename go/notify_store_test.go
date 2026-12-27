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
	t.Cleanup(func() { closeStore(t, st) })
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
	t.Cleanup(func() { closeStore(t, st) })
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
