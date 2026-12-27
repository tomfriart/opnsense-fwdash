package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

// OPNsense that takes the connection and never answers (off, or still
// starting): fwdash must be up within seconds, not after the full timeout.
func TestStartDoesNotWaitForOPNsense(t *testing.T) {
	gone := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-gone:
		}
	}))
	defer srv.Close()
	defer close(gone)
	st, err := OpenStore(filepath.Join(t.TempDir(), "t.db"), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	old := startWait
	startWait = 200 * time.Millisecond
	defer func() { startWait = old }()
	hub := NewHub()
	a := NewApp(NewOPN(srv.URL, "k", "s", true), NewGeo(t.TempDir()), st, hub)
	a.notif = NewNotifier(st, hub)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Start(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Error("the start waits for an OPNsense that does not answer")
	}
	cancel()
	<-done
	time.Sleep(300 * time.Millisecond) // the pollers end before the database file goes away
}
