package main

// fwdash makes OPNsense look for updates itself, not only read its last result.

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestCheckFirmwareStartsACheck(t *testing.T) {
	firmwareWait = time.Millisecond
	var mu sync.Mutex
	var calls []string
	polls := 0
	busyFirst := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, r.Method+" "+r.URL.Path)
		switch r.URL.Path {
		case "/api/core/firmware/upgradestatus":
			polls++
			if busyFirst || polls == 2 { // still running on the first poll after the start
				w.Write([]byte(`{"status":"running"}`))
				return
			}
			w.Write([]byte(`{"status":"done"}`))
		case "/api/core/firmware/check":
			w.Write([]byte(`{"status":"ok","msg_uuid":"x"}`))
		case "/api/core/firmware/status":
			w.Write([]byte(`{"status":"update","status_msg":"There are 2 updates available.","last_check":"now","product":{"product_version":"26.7"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	a, _ := newTestApp(t)
	a.opn = NewOPN(srv.URL, "k", "s", false)
	a.auditAt = time.Now() // the audit has its own test
	if err := a.checkFirmware(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := []string{"GET /api/core/firmware/upgradestatus", "POST /api/core/firmware/check",
		"GET /api/core/firmware/upgradestatus", "GET /api/core/firmware/upgradestatus", "GET /api/core/firmware/status"}
	if len(calls) != len(want) {
		t.Fatalf("calls %v", calls)
	}
	for i := range want {
		if calls[i] != want[i] {
			t.Fatalf("calls %v", calls)
		}
	}
	if a.firmware.Checked != "now" || a.firmware.Status != "update" {
		t.Fatalf("result not read: %+v", a.firmware)
	}
	// an update in progress: leave it alone
	calls, busyFirst = nil, true
	if err := a.checkFirmware(t.Context()); err != nil || len(calls) != 1 {
		t.Fatalf("busy: %v %v", err, calls)
	}
}
