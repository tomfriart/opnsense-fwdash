package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"time"
)

func TestGoVer(t *testing.T) {
	for in, want := range map[string]string{"go1.25.3": "1.25.3", "go1.24.1 X:nocoverageredesign": "1.24.1", "devel go1.26-abc": "", "": ""} {
		if got := goVer(in); got != want {
			t.Errorf("goVer(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSelfPackagesReadsModulesAndDebian(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "tzdata"), []byte("Package: tzdata\nVersion: 2099a-0+deb12u1\nArchitecture: all\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "tzdata.md5sums"), []byte("x  usr/share/zoneinfo/UTC\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "netbase"), []byte("Package: netbase\nVersion: 6.4\n"), 0o644)
	rel := filepath.Join(dir, "os-release")
	os.WriteFile(rel, []byte("PRETTY_NAME=\"Distroless\"\nID=\"debian\"\nVERSION_ID=\"12\"\n"), 0o644)
	eco := debianEco(filepath.Join(dir, "missing"), rel)
	if eco != "Debian:12" {
		t.Fatalf("ecosystem %q", eco)
	}
	bi := &debug.BuildInfo{Deps: []*debug.Module{
		{Path: "modernc.org/sqlite", Version: "v1.38.2"},
		{Path: "example.com/old", Version: "v1.0.0", Replace: &debug.Module{Path: "example.com/fork", Version: "v1.0.1"}},
	}}
	pkgs, mods, deb := selfPackages(bi, "go1.25.3", dir, eco)
	want := []selfPkg{{"Go", "stdlib", "1.25.3"}, {"Go", "modernc.org/sqlite", "1.38.2"}, {"Go", "example.com/fork", "1.0.1"}, {"Debian:12", "netbase", "6.4"}, {"Debian:12", "tzdata", "2099a-0+deb12u1"}}
	if mods != 2 || deb != 2 || len(pkgs) != len(want) {
		t.Fatalf("%d modules, %d debian: %+v", mods, deb, pkgs)
	}
	for i := range want {
		if pkgs[i] != want[i] {
			t.Fatalf("package %d: %+v, want %+v", i, pkgs[i], want[i])
		}
	}
	if os.WriteFile(rel, []byte("ID=alpine\nVERSION_ID=3.20\n"), 0o644); debianEco(rel) != "" {
		t.Fatal("not Debian: no Debian packages to check")
	}
}

func TestNormFunc(t *testing.T) {
	for in, want := range map[string]string{
		"net/http.(*Client).Do":                      "net/http Client.Do",
		"net/http.Header.Get":                        "net/http Header.Get",
		"golang.org/x/net/http2.(*Framer).ReadFrame": "golang.org/x/net/http2 Framer.ReadFrame",
		"encoding/json.Marshal":                      "encoding/json Marshal",
		"slices.Sort[...]":                           "slices Sort",
		"main.main":                                  "main main",
	} {
		p, s := normFunc(in)
		if p+" "+s != want {
			t.Errorf("normFunc(%q) = %q %q, want %q", in, p, s, want)
		}
	}
}

// fwdash reads its own function names from its program file (here: the test program).
func TestReadFuncsOfThisProgram(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("ELF only")
	}
	exe, _ := os.Executable()
	fs, err := readFuncs(exe)
	if err != nil {
		t.Fatal(err)
	}
	if !fs.pkgs["net/http"] || !fs.pkgs["encoding/json"] || !fs.pkgs["fwdash"] {
		t.Fatalf("%d packages: net/http %v, encoding/json %v, fwdash %v", len(fs.pkgs), fs.pkgs["net/http"], fs.pkgs["encoding/json"], fs.pkgs["fwdash"])
	}
	if fs.pkgs["golang.org/x/sys/windows"] || fs.pkgs["net/rpc"] {
		t.Fatal("packages fwdash does not use are not in it")
	}
}

// made-up advisories in OSV's format
var osvFixtures = map[string]string{
	"GO-2099-0001": `{"id":"GO-2099-0001","summary":"Request smuggling in net/http","aliases":["CVE-2099-0001","GHSA-xxxx-yyyy-zzzz"],
		"affected":[{"package":{"name":"stdlib","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.21.9"},{"introduced":"1.22.0-0"},{"fixed":"1.22.2"}]}],
		"ecosystem_specific":{"imports":[{"path":"net/http","symbols":["Client.Do","Transport.RoundTrip"]}]}}],
		"database_specific":{"url":"https://pkg.go.dev/vuln/GO-2099-0001"}}`,
	"GO-2099-0002": `{"id":"GO-2099-0002","summary":"Overflow in golang.org/x/sys/windows","aliases":["CVE-2099-0002"],
		"affected":[{"package":{"name":"golang.org/x/sys","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.99.0"}]}],
		"ecosystem_specific":{"imports":[{"path":"golang.org/x/sys/windows","goos":["windows"],"symbols":["NewThing"]}]}}]}`,
	"GO-2099-0003": `{"id":"GO-2099-0003","summary":"Withdrawn","withdrawn":"2099-01-01T00:00:00Z","affected":[{"package":{"name":"stdlib","ecosystem":"Go"}}]}`,
	"GO-2099-0004": `{"id":"GO-2099-0004","summary":"Flaw in a package fwdash does not use","aliases":["CVE-2099-0004"],
		"affected":[{"package":{"name":"stdlib","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.22.5"}]}],
		"ecosystem_specific":{"imports":[{"path":"net/rpc","symbols":["Dial"]}]}}]}`,
	"DLA-9999-1": `{"id":"DLA-9999-1","summary":"tzdata - new timezone database","affected":[{"package":{"name":"tzdata","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2099b-0+deb12u1"}]}]}]}`,
	"DLA-9998-1": `{"id":"DLA-9998-1","summary":"ca-certificates - security update","affected":[{"package":{"name":"ca-certificates","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"20990101~deb12u1"}]}]}]}`,
}

// osvServer answers like OSV.dev: byName lists the advisories per package.
func osvServer(t *testing.T, byName map[string][]string, fail *bool) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if *fail {
			http.Error(w, "down", 503)
			return
		}
		if r.URL.Path == "/querybatch" {
			var q struct {
				Queries []struct {
					Package struct{ Name string } `json:"package"`
				} `json:"queries"`
			}
			json.NewDecoder(r.Body).Decode(&q)
			type ref struct {
				ID string `json:"id"`
			}
			res := make([]map[string][]ref, len(q.Queries))
			for i, x := range q.Queries {
				res[i] = map[string][]ref{}
				for _, id := range byName[x.Package.Name] {
					res[i]["vulns"] = append(res[i]["vulns"], ref{id})
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"results": res})
			return
		}
		if body, ok := osvFixtures[strings.TrimPrefix(r.URL.Path, "/vulns/")]; ok {
			w.Write([]byte(body))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestOSVCheckKeepsOnlyWhatConcernsFwdash(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("ELF only")
	}
	exe, _ := os.Executable()
	fs, err := readFuncs(exe)
	if err != nil {
		t.Fatal(err)
	}
	fail := false
	srv := osvServer(t, map[string][]string{
		"stdlib":           {"GO-2099-0001", "GO-2099-0003", "GO-2099-0004"},
		"golang.org/x/sys": {"GO-2099-0002"},
		"tzdata":           {"DLA-9999-1"},
		"ca-certificates":  {"DLA-9998-1"},
	}, &fail)
	pkgs := []selfPkg{{"Go", "stdlib", "1.22.0"}, {"Go", "golang.org/x/sys", "0.34.0"}, {"Debian:12", "tzdata", "2099a-0+deb12u1"}, {"Debian:12", "ca-certificates", "20250419~deb12u1"}}
	vulns, skipped, err := osvCheck(context.Background(), srv.Client(), srv.URL, pkgs, fs)
	if err != nil {
		t.Fatal(err)
	}
	// kept: the net/http flaw (fwdash calls Client.Do) and the Debian security update;
	// left out: Windows only, withdrawn, a package fwdash does not use, new time zone data
	if len(vulns) != 2 || skipped != 4 {
		t.Fatalf("skipped %d: %+v", skipped, vulns)
	}
	ca, std := vulns[0], vulns[1]
	if std.ID != "GO-2099-0001" || std.Fixed != "1.22.2" || len(std.CVEs) != 1 || std.CVEs[0] != "CVE-2099-0001" || std.URL != "https://pkg.go.dev/vuln/GO-2099-0001" || std.Version != "1.22.0" {
		t.Fatalf("stdlib: %+v", std)
	}
	if ca.ID != "DLA-9998-1" || ca.Fixed != "20990101~deb12u1" || ca.URL != "https://osv.dev/vulnerability/DLA-9998-1" {
		t.Fatalf("ca-certificates: %+v", ca)
	}
	// without fwdash's functions, every Go advisory for this system counts
	vulns, skipped, _ = osvCheck(context.Background(), srv.Client(), srv.URL, pkgs, nil)
	if len(vulns) != 3 || skipped != 3 {
		t.Fatalf("by version only: skipped %d, %+v", skipped, vulns)
	}
	fail = true
	if _, _, err := osvCheck(context.Background(), srv.Client(), srv.URL, pkgs, fs); err == nil {
		t.Fatal("OSV.dev down: no error")
	}
}

func TestFixedInPicksTheFirstFixAbove(t *testing.T) {
	var v osvVuln
	json.Unmarshal([]byte(osvFixtures["GO-2099-0001"]), &v)
	for in, want := range map[string]string{"1.21.0": "1.21.9", "1.22.1": "1.22.2", "1.23.0": ""} {
		if got := fixedIn(&v, selfPkg{"Go", "stdlib", in}); got != want {
			t.Errorf("fixedIn(%s) = %q, want %q", in, got, want)
		}
	}
}

func TestSelfAuditNotifiesOnceAndSurvivesFailure(t *testing.T) {
	a := testApp(t)
	st := a.st
	a.notif.Save(NotifySettings{Rules: map[string]bool{"self_vuln": true}, QuietOff: true})
	fail := false
	srv := osvServer(t, map[string][]string{"stdlib": {"GO-2099-0001"}}, &fail)
	a.selfHTTP, a.selfAPI = srv.Client(), srv.URL
	vulns := []SelfVuln{{ID: "GO-2099-0001", Pkg: "stdlib", Version: "1.22.0", Title: "Request smuggling in net/http", CVEs: []string{"CVE-2099-0001"}, URL: "https://pkg.go.dev/vuln/GO-2099-0001", Fixed: "1.22.2"}}
	a.setSelfAudit(SelfAudit{Checked: time.Now().UnixMilli(), Vulns: vulns})
	n := notes(t, st, "self_vuln")
	if len(n) != 1 || !strings.Contains(n[0], "• Go 1.22.0: Request smuggling in net/http (CVE-2099-0001) · fixed in 1.22.2") || !strings.Contains(n[0], "docker compose build --pull") {
		t.Fatalf("%q", n)
	}
	a.setSelfAudit(SelfAudit{Checked: time.Now().UnixMilli(), Vulns: vulns})
	if n := notes(t, st, "self_vuln"); len(n) != 1 {
		t.Fatalf("notified again: %q", n)
	}
	// a real check against the test server: this program's own packages
	if err := a.runSelfCheck(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a.selfAudit.Checked == 0 || a.selfAudit.Go == "" || a.selfAudit.Modules == 0 || a.selfAudit.Err != "" || a.selfAudit.Build == "" {
		t.Fatalf("%+v", a.selfAudit)
	}
	// OSV.dev down: the last result stays, with the error
	ok := a.selfAudit
	fail = true
	if err := a.runSelfCheck(context.Background()); err == nil {
		t.Fatal("no error")
	}
	if a.selfAudit.Checked != ok.Checked || a.selfAudit.Err == "" || len(a.selfAudit.Vulns) != len(ok.Vulns) {
		t.Fatalf("after a failure: %+v", a.selfAudit)
	}
	// kept across a restart; switched off says so
	b := NewApp(&OPN{}, NewGeo(t.TempDir()), st, NewHub())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b.startSelfCheck(ctx, true)
	if b.selfAudit.Checked != ok.Checked {
		t.Fatalf("not loaded: %+v", b.selfAudit)
	}
	c := NewApp(&OPN{}, NewGeo(t.TempDir()), st, NewHub())
	c.startSelfCheck(ctx, false)
	if !c.selfAudit.Off {
		t.Fatal("SELF_VULN_CHECK=false: not marked off")
	}
}

// the OPNsense full view and its report show the check of fwdash itself
func TestOPNsenseViewShowsFwdashItself(t *testing.T) {
	a, h := seedReportData(t)
	a.mu.Lock()
	a.selfAudit = SelfAudit{Checked: time.Now().UnixMilli(), Go: "1.22.0", Modules: 12, Vulns: []SelfVuln{{ID: "GO-2099-0001", Pkg: "stdlib", Version: "1.22.0", Title: "Request smuggling in net/http", CVEs: []string{"CVE-2099-0001"}, Fixed: "1.22.2"}}}
	a.mu.Unlock()
	r := panelJSON(t, h, "/api/panel?id=opnsense")
	var stat *Stat
	for i := range r.Stats {
		if r.Stats[i].Label == "fwdash itself" {
			stat = &r.Stats[i]
		}
	}
	if stat == nil || stat.Value != "1 known vulnerability" || !strings.Contains(stat.Sub, "Go 1.22.0") {
		t.Fatalf("stat: %+v", stat)
	}
	var tab *Table
	for _, s := range r.Sections {
		if s.Table != nil && s.Table.ID == "selfvulns" {
			tab = s.Table
		}
	}
	if tab == nil || len(tab.Rows) != 1 || tab.Rows[0][0].V != "Go" || tab.Rows[0][5].V != "1.22.2" {
		t.Fatalf("table: %+v", tab)
	}
	if txt := getURL(t, h, "/api/report?panels=opnsense&format=txt").Body.String(); !strings.Contains(txt, "GO-2099-0001") {
		t.Fatal("not in the text report")
	}
	a.mu.Lock()
	a.selfAudit = SelfAudit{Off: true}
	a.mu.Unlock()
	for _, s := range panelJSON(t, h, "/api/panel?id=opnsense").Stats {
		if s.Label == "fwdash itself" && s.Value != "not checked" {
			t.Fatalf("off: %+v", s)
		}
	}
}
