package main

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestConnectionWatch(t *testing.T) {
	a := testApp(t)
	a.notif.Save(NotifySettings{Rules: map[string]bool{"conn_lost": true}, QuietOff: true})
	now := time.Now()
	// the API fails for 3 minutes: nothing yet
	a.linkResult("OPNsense", errors.New("dial tcp 192.0.2.1:443: connect: connection refused"))
	a.links["OPNsense"].failSince = now.Add(-3 * time.Minute).UnixMilli()
	a.checkLinks(now)
	if n := a.st.CountNotifications(); n != 0 {
		t.Fatalf("notified within the grace time: %d", n)
	}
	// after 6 minutes: one urgent notice, only once
	a.checkLinks(now.Add(3 * time.Minute))
	a.checkLinks(now.Add(4 * time.Minute))
	list := a.st.Notifications(0, 10)
	if len(list) != 1 || !strings.Contains(list[0].Title, "lost its connection to OPNsense") || !strings.Contains(list[0].Body, "192.0.2.1 refuses connections") {
		t.Fatalf("lost notice: %+v", list)
	}
	// back: a "reconnected" notice
	if a.apiWhy == "" || a.apiSince == 0 {
		t.Fatal("the page does not get the reason")
	}
	a.linkResult("OPNsense", nil)
	if a.apiWhy != "" || a.apiSince != 0 {
		t.Fatalf("still shown as lost: %q", a.apiWhy)
	}
	list = a.st.Notifications(0, 10)
	if len(list) != 2 || !strings.Contains(list[0].Title, "reconnected") {
		t.Fatalf("reconnect notice: %+v", list)
	}
	// a short failure that recovers says nothing
	a.linkResult(linkStream, errors.New("x"))
	a.linkResult(linkStream, nil)
	if a.st.CountNotifications() != 2 {
		t.Fatal("short failure notified")
	}
}

func TestDowntimeNote(t *testing.T) {
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.Local)
	if tt, _ := downtimeNote(now.Add(-2*time.Minute).UnixMilli(), now.UnixMilli()); tt != "" {
		t.Fatal("a quick restart was reported")
	}
	tt, b := downtimeNote(now.Add(-3*time.Hour).UnixMilli(), now.UnixMilli())
	if tt != "fwdash was not running" || !strings.Contains(b, "06:00 to 09:00 (3h 00m)") {
		t.Fatalf("%q %q", tt, b)
	}
}

func TestWhyOPNsenseDoesNotAnswer(t *testing.T) {
	for msg, want := range map[string]string{
		"dial tcp 192.0.2.1:442: connect: connection refused":                    "192.0.2.1:442 refuses connections",
		"tls: failed to verify certificate: x509: certificate signed by unknown": "OPNSENSE_TLS_FINGERPRINT",
		"GET /api/x: HTTP 401: Unauthorized":                                     "does not accept the API key",
		"GET /api/x: HTTP 403: Forbidden":                                        "lacks a privilege",
		"context deadline exceeded (Client.Timeout exceeded)":                    "no answer from 192.0.2.1:442",
		"unexpected EOF": "closed the connection",
	} {
		if got := apiProblem(errors.New(msg), "https://192.0.2.1:442"); !strings.Contains(got, want) {
			t.Errorf("%q: %q", msg, got)
		}
	}
	if apiProblem(nil, "x") != "" {
		t.Error("a reason without an error")
	}
}
