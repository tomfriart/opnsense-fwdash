package main

import (
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWgQuietSkipsOfflineAlert(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "t.db"), 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeStore(t, st) })
	hub := NewHub()
	a := NewApp(nil, nil, st, hub)
	a.notif = NewNotifier(st, hub)
	cfg := a.notif.Settings()
	cfg.Rules["wg_offline"] = true
	cfg.QuietOff = true
	if err := a.notif.Save(cfg); err != nil {
		t.Fatal(err)
	}
	a.loadMore()
	up := []WGPeer{{Name: "phone", Tunnel: "wg0", HSAge: 10}, {Name: "office", Tunnel: "wg0", HSAge: 10}}
	a.wg = up

	// switch alerts off for the phone through the API
	rec := httptest.NewRecorder()
	a.handleWgQuiet(rec, httptest.NewRequest("POST", "/api/wg/quiet", strings.NewReader(`{"tunnel":"wg0","name":"phone","quiet":true}`)))
	if rec.Code != 200 {
		t.Fatalf("quiet: %d %s", rec.Code, rec.Body)
	}
	// unknown peers are refused
	rec = httptest.NewRecorder()
	a.handleWgQuiet(rec, httptest.NewRequest("POST", "/api/wg/quiet", strings.NewReader(`{"tunnel":"wg0","name":"ghost","quiet":true}`)))
	if rec.Code != 404 {
		t.Fatalf("unknown peer accepted: %d", rec.Code)
	}

	down := []WGPeer{{Name: "phone", Tunnel: "wg0", HSAge: 99999}, {Name: "office", Tunnel: "wg0", HSAge: 99999}}
	a.checkWG(up, down)
	items := st.Notifications(0, 10)
	if len(items) != 1 || !strings.Contains(items[0].Body, "office") {
		t.Fatalf("want only the office alert, got %+v", items)
	}

	// the choice survives a restart
	a2 := NewApp(nil, nil, st, hub)
	a2.loadMore()
	if !a2.wgQuiet("wg0", "phone") || a2.wgQuiet("wg0", "office") {
		t.Fatal("setting not kept after restart")
	}
}
