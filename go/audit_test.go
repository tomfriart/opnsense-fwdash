package main

import (
	"strings"
	"testing"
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
	a.setAudit(au)
	if a.audit.Vulns[1].FixedBy != "1.5.8" || a.audit.Vulns[0].FixedBy != "" {
		t.Fatalf("fixed by: %+v", a.audit.Vulns)
	}
	n := notes(t, st, "vulnerable")
	if len(n) != 1 || !strings.Contains(n[0], "zstd 1.5.7_2: Zstandard -- first flaw (+1 more) (CVE-2099-0002, CVE-2099-0003) · the pending OPNsense update installs 1.5.8") || !strings.Contains(n[0], "python313 3.13.1") {
		t.Fatalf("%q", n)
	}
	au, _ = ParseAudit(auditLog) // the same again: nothing new
	a.setAudit(au)
	if n := notes(t, st, "vulnerable"); len(n) != 1 {
		t.Fatalf("notified again: %q", n)
	}
}
