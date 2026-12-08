package main

// fwdash makes OPNsense look for updates and run its security audit itself,
// and reads the result of exactly the action it started.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeFW is OPNsense's firmware API: an action, once started, can still show
// the previous action's log for a while (lag), then runs, then is done.
type fakeFW struct {
	mu       sync.Mutex
	calls    []string
	busy     bool    // an update is running
	lag, run int     // polls after a start: previous log, then "running"
	lagLog   *string // what the log shows during the lag (nil: the previous log)
	log      string
	pending  string
	step     int
	n        int
	version  string
	upgrades []FwPkg
	auditLog string
}

func (f *fakeFW) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	out := func(v any) { json.NewEncoder(w).Encode(v) }
	switch r.URL.Path {
	case "/api/core/firmware/upgradestatus":
		if f.busy {
			out(map[string]string{"status": "running", "log": "updating…"})
			return
		}
		if f.pending != "" {
			f.step++
			switch {
			case f.step <= f.lag:
				l := f.log
				if f.lagLog != nil {
					l = *f.lagLog
				}
				out(map[string]string{"status": "done", "log": l})
				return
			case f.step <= f.lag+f.run:
				out(map[string]string{"status": "running", "log": "working…"})
				return
			}
			f.log, f.pending = f.pending, ""
		}
		out(map[string]string{"status": "done", "log": f.log})
	case "/api/core/firmware/check":
		f.n++
		f.pending, f.step = fmt.Sprintf("***GOT REQUEST TO CHECK FOR UPDATES***\ncheck %d\n***DONE***", f.n), 0
		out(map[string]string{"status": "ok"})
	case "/api/core/firmware/audit":
		f.pending, f.step = f.auditLog, 0
		out(map[string]string{"status": "ok"})
	case "/api/core/firmware/status":
		var up []map[string]string
		for _, p := range f.upgrades {
			up = append(up, map[string]string{"name": p.Name, "current_version": p.From, "new_version": p.To})
		}
		status := "none"
		if len(up) > 0 {
			status = "update"
		}
		out(map[string]any{"status": status, "status_msg": "", "last_check": "now", "product": map[string]string{"product_version": f.version}, "upgrade_packages": up})
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeFW) called(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.HasSuffix(c, path) {
			n++
		}
	}
	return n
}

func fwApp(t *testing.T, f *fakeFW) (*App, *Store) {
	firmwareWait = time.Millisecond
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	a, st := newTestApp(t)
	a.opn = NewOPN(srv.URL, "k", "s", false)
	return a, st
}

func TestCheckFirmwareStartsACheck(t *testing.T) {
	f := &fakeFW{run: 1, version: "26.7", log: "***GOT REQUEST TO AUDIT SECURITY***\nold\n***DONE***"}
	a, _ := fwApp(t, f)
	a.auditAt, a.auditVer = time.Now(), "26.7" // the audit is not due
	if err := a.checkFirmware(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := "GET /api/core/firmware/upgradestatus POST /api/core/firmware/check GET /api/core/firmware/upgradestatus GET /api/core/firmware/upgradestatus GET /api/core/firmware/status"
	if got := strings.Join(f.calls, " "); got != want {
		t.Fatalf("calls %s", got)
	}
	if a.firmware.Checked != "now" || a.firmware.Version != "26.7" {
		t.Fatalf("result not read: %+v", a.firmware)
	}
	// an update in progress: leave it alone
	f.calls, f.busy = nil, true
	if err := a.checkFirmware(t.Context()); err != nil || len(f.calls) != 1 {
		t.Fatalf("busy: %v %v", err, f.calls)
	}
}

func TestFirmwareRunWaitsForItsOwnLog(t *testing.T) {
	empty := ""
	for _, c := range []struct {
		name   string
		lag    int
		lagLog *string
	}{
		{"OPNsense starts the action late", 3, nil},
		{"the log is empty while it starts", 2, &empty},
	} {
		f := &fakeFW{lag: c.lag, lagLog: c.lagLog, log: "***GOT REQUEST TO CHECK FOR UPDATES***\nthe previous check\n***DONE***", auditLog: auditLog}
		a, _ := fwApp(t, f)
		out, ran, err := a.firmwareRun(t.Context(), "/api/core/firmware/audit")
		if err != nil || !ran || out != auditLog {
			t.Fatalf("%s: %v %v %q", c.name, err, ran, out)
		}
	}
	// the same log twice in a row is still the new one once "running" was seen
	f := &fakeFW{run: 2, log: auditLog, auditLog: auditLog}
	a, _ := fwApp(t, f)
	if out, ran, err := a.firmwareRun(t.Context(), "/api/core/firmware/audit"); err != nil || !ran || out != auditLog {
		t.Fatalf("same log: %v %v %q", err, ran, out)
	}
}

func TestAuditFollowsAnUpdate(t *testing.T) {
	f := &fakeFW{version: "26.7.3", upgrades: []FwPkg{{Name: "zstd", From: "1.5.7_2", To: "1.6.0"}}, auditLog: auditLog}
	a, _ := fwApp(t, f)
	au, _ := ParseAudit(auditLog)
	au.Checked = time.Now().UnixMilli()
	a.setAudit(au, "26.7.3")
	if a.audit.Vulns[1].FixedBy != "" {
		t.Fatal("no update known yet")
	}
	// a pending update shows up: the hint follows it without a new audit
	if err := a.pollFirmware(t.Context()); err != nil {
		t.Fatal(err)
	}
	if a.audit.Vulns[1].FixedBy != "1.6.0" || a.audit.Vulns[0].FixedBy != "" {
		t.Fatalf("fixes: %+v", a.audit.Vulns)
	}
	select {
	case <-a.fwKick:
		t.Fatal("no new audit for a pending update")
	default:
	}
	// OPNsense was updated: audit again now, not in 6 hours
	f.version, f.upgrades = "26.7.4", nil
	if err := a.pollFirmware(t.Context()); err != nil {
		t.Fatal(err)
	}
	if a.audit.Vulns[1].FixedBy != "" {
		t.Fatal("the update is installed: no pending version any more")
	}
	select {
	case <-a.fwKick:
	default:
		t.Fatal("the update did not start a new audit")
	}
	if err := a.checkFirmware(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.called("/api/core/firmware/audit") != 1 || a.auditVer != "26.7.4" {
		t.Fatalf("audit after the update: %d, version %q", f.called("/api/core/firmware/audit"), a.auditVer)
	}
}

func TestAuditKeptAcrossRestart(t *testing.T) {
	a, st := newTestApp(t)
	au, _ := ParseAudit(auditLog)
	au.Checked = time.Now().UnixMilli()
	a.setAudit(au, "26.7.3")
	b := NewApp(&OPN{}, NewGeo(t.TempDir()), st, NewHub())
	b.loadAudit()
	if len(b.audit.Vulns) != 3 || b.auditVer != "26.7.3" || time.Since(b.auditAt) > time.Minute {
		t.Fatalf("after a restart: %+v %q %v", b.audit, b.auditVer, b.auditAt)
	}
}
