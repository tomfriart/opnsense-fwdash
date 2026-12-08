package main

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

const auditLog = `***GOT REQUEST TO AUDIT SECURITY***
Currently running OPNsense 26.7 (amd64)
Fetching vuln.xml.xz: .......... done
python313-3.13.1 is vulnerable:
  Python -- example flaw
  CVE: CVE-2099-0001
  WWW: https://vuxml.example/a.html

zstd-1.5.7_2 is vulnerable:
  Zstandard -- first flaw
  CVE: CVE-2099-0002
  WWW: https://vuxml.example/b.html

  zstd -- second flaw
  CVE: CVE-2099-0002
  CVE: CVE-2099-0003
  WWW: https://vuxml.example/c.html

3 problem(s) in 2 package(s) found.
***DONE***`

func TestParseAudit(t *testing.T) {
	au, ok := ParseAudit(auditLog)
	if !ok || len(au.Vulns) != 3 {
		t.Fatalf("%v %+v", ok, au)
	}
	v := au.Vulns[2]
	if v.Name != "zstd" || v.Version != "1.5.7_2" || v.Title != "zstd -- second flaw" || len(v.CVEs) != 2 || v.URL != "https://vuxml.example/c.html" {
		t.Fatalf("%+v", v)
	}
	if _, ok := ParseAudit("***GOT REQUEST TO AUDIT SECURITY***\nrunning"); ok {
		t.Fatal("an unfinished audit was accepted")
	}
	if au, ok := ParseAudit("***GOT REQUEST TO AUDIT SECURITY***\n0 problem(s) in 0 package(s) found.\n***DONE***"); !ok || len(au.Vulns) != 0 {
		t.Fatalf("clean audit: %v %+v", ok, au)
	}
}

func TestAuditNotifiesOnlyNewOnes(t *testing.T) {
	a, st := newTestApp(t)
	a.firmware.Packages = []FwPkg{{Name: "zstd", Kind: "upgrade", From: "1.5.7_2", To: "1.5.8"}}
	au, _ := ParseAudit(auditLog)
	a.setAudit(au, "26.7")
	if a.audit.Vulns[1].FixedBy != "1.5.8" || a.audit.Vulns[0].FixedBy != "" {
		t.Fatalf("fixed by: %+v", a.audit.Vulns)
	}
	n := notes(t, st, "vulnerable")
	if len(n) != 1 || !strings.Contains(n[0], "zstd 1.5.7_2: Zstandard -- first flaw (+1 more) (CVE-2099-0002, CVE-2099-0003) · the pending OPNsense update installs 1.5.8") || !strings.Contains(n[0], "python313 3.13.1") {
		t.Fatalf("%q", n)
	}
	au, _ = ParseAudit(auditLog) // the same again: nothing new
	a.setAudit(au, "26.7")
	if n := notes(t, st, "vulnerable"); len(n) != 1 {
		t.Fatalf("notified again: %q", n)
	}
}

func TestParseAuditOnlyAcceptsAFinishedAudit(t *testing.T) {
	// the database could not be downloaded: no result, not "no vulnerabilities"
	failed := "***GOT REQUEST TO AUDIT SECURITY***\nFetching vuln.xml.xz: \npkg: cannot fetch vuln.xml: No address record\n***DONE***"
	if _, ok := ParseAudit(failed); ok {
		t.Fatal("a failed audit was read as clean")
	}
	for _, clean := range []string{"0 problem(s) in 0 installed package(s) found.", "0 problem(s) in the installed packages found."} {
		au, ok := ParseAudit("***GOT REQUEST TO AUDIT SECURITY***\n" + clean + "\n***DONE***")
		if !ok || len(au.Vulns) != 0 {
			t.Fatalf("%q: %v %+v", clean, ok, au)
		}
	}
}

func TestParseAuditIgnoresOtherIndentedLines(t *testing.T) {
	log := strings.Replace(auditLog, "  WWW: https://vuxml.example/a.html\n", "  WWW: https://vuxml.example/a.html\n  Packages that depend on python313: py313-foo, py313-bar\n", 1)
	log = strings.Replace(log, "  Zstandard -- first flaw\n", "  Zstandard -- first flaw\n    (a note pkg prints under it)\n", 1)
	au, ok := ParseAudit(log)
	if !ok || len(au.Vulns) != 3 || au.Problems != 3 {
		t.Fatalf("%v %d %+v", ok, au.Problems, au.Vulns)
	}
	for _, v := range au.Vulns {
		if strings.Contains(v.Title, "depend") || strings.Contains(v.Title, "note") {
			t.Fatalf("not an advisory: %q", v.Title)
		}
	}
}

func TestAuditTextIsCapped(t *testing.T) {
	var list []Vuln
	for i := 0; i < 20; i++ {
		list = append(list, Vuln{Name: fmt.Sprintf("pkg%02d", i), Version: "1.0", Title: "flaw", CVEs: []string{"CVE-2099-0001"}})
	}
	txt := auditText(list)
	if strings.Count(txt, "• ") != auditMaxPkgs || !strings.Contains(txt, "… and 5 more packages") {
		t.Fatalf("%s", txt)
	}
}

func TestClipKeepsWholeCharacters(t *testing.T) {
	long := strings.Repeat("é→", 3000)
	c := clip(long, 4000)
	if utf8.RuneCountInString(c) != 4000 || !utf8.ValidString(c) || !strings.HasSuffix(c, "…") {
		t.Fatalf("clip: %d runes, valid %v", utf8.RuneCountInString(c), utf8.ValidString(c))
	}
	if clip("short", 10) != "short" {
		t.Fatal("a short text was changed")
	}
}
