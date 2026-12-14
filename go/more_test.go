package main

import (
	"os"
	"strings"
	"testing"
)

func fx(t *testing.T, name string) []byte {
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseForwards(t *testing.T) {
	list, err := ParseForwards(fx(t, "dnat.json"))
	if err != nil || len(list) == 0 {
		t.Fatalf("%d %v", len(list), err)
	}
	enabled := 0
	for _, e := range list {
		if e.Kind != "forward" || e.Desc == "automatic" {
			t.Fatalf("bad entry %+v", e)
		}
		if e.Enabled {
			enabled++
		}
	}
	if enabled != 2 { // webapp and Plex via the VPS tunnel
		t.Fatalf("expected 2 enabled forwards, got %d", enabled)
	}
}

func TestParseStates(t *testing.T) {
	cs, err := ParseStates(fx(t, "states.json"))
	if err != nil || len(cs) == 0 {
		t.Fatalf("%d %v", len(cs), err)
	}
	for _, c := range cs {
		if !stateID.MatchString(c.ID) {
			t.Fatalf("state id %q would be rejected by the kill endpoint", c.ID)
		}
	}
	for _, bad := range []string{"../x", "1/2/3", "abc", "zz/11", "12;rm/1"} {
		if stateID.MatchString(bad) {
			t.Fatalf("accepted bad id %q", bad)
		}
	}
}

func TestParseLoginsFallback(t *testing.T) {
	ls, err := ParseLogins(fx(t, "audit.json"))
	if err != nil || len(ls) == 0 {
		t.Fatalf("%d %v", len(ls), err)
	}
	for _, l := range ls {
		// every WebGui failure in the sample is the TOTP fallback of alice's own login
		if !l.OK && l.Service == "WebGui" && !l.Fallback {
			t.Fatalf("TOTP fallback not recognised: %+v", l)
		}
	}
	syn := []byte(`{"rows":[
	 {"timestamp":"2026-12-05T10:00:00","line":" audit: user bob failed authentication for WebGui on X via Y at 203.0.113.9"},
	 {"timestamp":"2026-12-05T10:00:03","line":" audit: user alice failed authentication for WebGui on X via TOTP at 192.168.1.1"},
	 {"timestamp":"2026-12-05T10:00:04","line":" audit: user alice authenticated successfully for WebGui [using X] at 192.168.1.1"}]}`)
	ls, _ = ParseLogins(syn)
	var bob, tomFail Login
	for _, l := range ls {
		if l.User == "bob" {
			bob = l
		}
		if l.User == "alice" && !l.OK {
			tomFail = l
		}
	}
	if bob.Fallback || bob.From != "203.0.113.9" || !tomFail.Fallback {
		t.Fatalf("bob=%+v tomFail=%+v", bob, tomFail)
	}
}

func TestParseCerts(t *testing.T) {
	cs, err := ParseCerts(fx(t, "trust.json"), fx(t, "acme.json"))
	if err != nil || len(cs) == 0 {
		t.Fatalf("%d %v", len(cs), err)
	}
	found := false
	for i, c := range cs {
		if i > 0 && c.Expires < cs[i-1].Expires {
			t.Fatal("not sorted by expiry")
		}
		if c.Name != "" && strings.Contains(c.Name, "home.example.com") && c.AutoOn {
			found = true
			if c.RenewOK == nil || *c.RenewOK {
				t.Fatalf("failed renewal not detected: %+v", c)
			}
		}
	}
	if !found {
		t.Fatal("ACME certificate in use not listed")
	}
}

func TestParseServicesIfPools(t *testing.T) {
	sv, err := ParseServices(fx(t, "services.json"))
	if err != nil || len(sv) < 10 {
		t.Fatalf("%d %v", len(sv), err)
	}
	ifs, err := ParseIfStats(fx(t, "ifstats.json"))
	if err != nil || len(ifs) == 0 {
		t.Fatalf("%d %v", len(ifs), err)
	}
	for _, x := range ifs {
		if x.Name == "" || x.Device == "" {
			t.Fatalf("bad interface %+v", x)
		}
	}
	ps, err := ParsePools(fx(t, "kea_subnets.json"))
	if err != nil || len(ps) != 3 || ps[0].Size != 71 { // 192.168.1.80-150
		t.Fatalf("%+v %v", ps, err)
	}
}

func TestRedactDiff(t *testing.T) {
	in := []string{
		"+      <password>$2y$10$abc</password>",
		"-    <prv>LS0tLS1CRUdJTi</prv>",
		"+    <apikey>secretvalue</apikey>",
		"+    <descr>hello</descr>",
	}
	out := redactDiff(append([]string{}, in...))
	for i := 0; i < 3; i++ {
		if strings.Contains(out[i], "abc") || strings.Contains(out[i], "LS0t") || strings.Contains(out[i], "secretvalue") {
			t.Fatalf("secret not redacted: %s", out[i])
		}
	}
	if out[3] != in[3] {
		t.Fatalf("harmless line changed: %s", out[3])
	}
}

func TestCustomRuleNets(t *testing.T) {
	n, err := parseNet("192.168.70.0/24")
	if err != nil || !inNet(n, "192.168.70.16") || inNet(n, "192.168.1.5") {
		t.Fatal("cidr match")
	}
	if _, err := parseNet("not-an-ip"); err == nil {
		t.Fatal("accepted garbage")
	}
	if !inNet(nil, "1.2.3.4") {
		t.Fatal("empty condition must match anything")
	}
}

func TestRedactDiffMore(t *testing.T) {
	in := []string{
		"+        <otp_seed>JBSWY3DPEHPK3PXP</otp_seed>",
		"-      <ldap_bindpw>hunter2</ldap_bindpw>",
		"+    <pre-shared-key>S3cretPSK</pre-shared-key>",
		"     <tls>dGxzLWtleS1ib2R5</tls>",
		"+  <rocommunity>publicish</rocommunity>",
		"+  <pppoe-password type=\"base64\">cHBwb2U=</pppoe-password>",
		"+  <privkey>",
		"+    MULTILINEKEYPART1",
		"+    MULTILINEKEYPART2",
		"+  </privkey><descr>after</descr>",
		"+  <key/>",
		"     <descr>hello world</descr>",
		"+    <if>vlan0.20</if>",
		"@@ -10,7 +10,7 @@",
	}
	out := redactDiff(append([]string{}, in...))
	for _, l := range out[:10] {
		for _, s := range []string{"JBSWY", "hunter2", "S3cret", "dGxz", "publicish", "cHBwb2U", "MULTILINE"} {
			if strings.Contains(l, s) {
				t.Fatalf("secret %q not redacted: %s", s, l)
			}
		}
	}
	if !strings.Contains(out[9], "<descr>after</descr>") || !strings.HasPrefix(out[9], "+") {
		t.Fatalf("text after a multi-line secret lost: %q", out[9])
	}
	for i := 10; i < len(in); i++ {
		if out[i] != in[i] {
			t.Fatalf("harmless line changed: %q -> %q", in[i], out[i])
		}
	}
	if out[0] != "+        <otp_seed>"+hidden+"</otp_seed>" {
		t.Fatalf("unexpected form: %q", out[0])
	}
}

// A wrong password logs a TOTP failure and then a password failure a few
// seconds later: one attempt, not two.
func TestParseLoginsOneFailedAttempt(t *testing.T) {
	b := []byte(`{"rows":[
	{"timestamp":"2026-12-13T13:09:53","line":"user bob failed authentication for WebGui on OPNsense\\Auth\\Services\\WebGui via OPNsense\\Auth\\Local at 192.0.2.7"},
	{"timestamp":"2026-12-13T13:09:51","line":"user bob failed authentication for WebGui on OPNsense\\Auth\\Services\\WebGui via OPNsense\\Auth\\LocalTOTP at 192.0.2.7"},
	{"timestamp":"2026-12-13T13:00:00","line":"user eve failed authentication for WebGui on OPNsense\\Auth\\Services\\WebGui via OPNsense\\Auth\\LocalTOTP at 192.0.2.8"}]}`)
	l, err := ParseLogins(b)
	if err != nil {
		t.Fatal(err)
	}
	var shown int
	for _, x := range l {
		if !x.OK && !x.Fallback {
			shown++
		}
	}
	if shown != 2 { // bob once, eve once (a TOTP-only user: nothing followed)
		t.Fatalf("%d failed attempts shown: %+v", shown, l)
	}
}
