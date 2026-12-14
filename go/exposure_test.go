package main

import "testing"

// Only what the internet can reach: forwards on WAN, or through a VPN tunnel
// whose far end may forward to it; never a forward on an internal network.
func TestForwardReach(t *testing.T) {
	devs := map[string]string{"wan": "vlan0.20", "lan": "em0", "opt1": "vlan0.666", "opt12": "wg3", "opt4": "wg2"}
	for keys, want := range map[string]string{
		"wan": "wan", "lan": "", "opt1": "", "opt12": "tunnel", "lan,wan": "wan",
		"openvpn": "tunnel", "wireguard": "tunnel", "opt99": "",
	} {
		if got := fwdReach(keys, devs); got != want {
			t.Errorf("fwdReach(%q) = %q, want %q", keys, got, want)
		}
	}
}

// A floating rule with no interface applies to all of them, WAN included.
func TestRuleFacesInternet(t *testing.T) {
	for _, c := range []struct {
		ifs, dir, auto string
		want           bool
	}{
		{"wan", "in", "", true}, {"", "in", "", true}, {"lan,wan", "", "", true},
		{"lan", "in", "", false}, {"wan", "out", "", false}, {"WAN", "in", "1", false}, {"", "in", "1", false},
	} {
		if got := ruleFacesInternet(c.ifs, c.dir, c.auto); got != c.want {
			t.Errorf("ruleFacesInternet(%q,%q,%q) = %v", c.ifs, c.dir, c.auto, got)
		}
	}
}

func TestSelfTarget(t *testing.T) {
	for in, want := range map[string]string{"wanip": "", "(self)": "", "lanip": "", "": "", "192.168.1.248": "192.168.1.248", "lan": "lan", "opt12ip": "", "myserverip": "myserverip"} {
		if got := selfTarget(in); got != want {
			t.Errorf("selfTarget(%q) = %q, want %q", in, got, want)
		}
	}
}

// The rule counters may arrive after the exposure list (both polls start
// together): they are filled in whenever either one comes.
func TestRulePacketsFilledLater(t *testing.T) {
	list := []Exposed{{Kind: "rule", uuid: "a"}, {Kind: "forward"}, {Kind: "rule", uuid: "b"}}
	got, ch := rulePackets(list, []RuleUse{{UUID: "a", Packets: 42}})
	if !ch || list[0].Packets != 0 {
		t.Fatal("no change reported, or the old list was written to")
	}
	if got[0].Packets != 42 || got[2].Packets != 0 || got[1].Packets != 0 {
		t.Fatalf("%+v", got)
	}
	if _, ch := rulePackets(got, []RuleUse{{UUID: "a", Packets: 42}}); ch {
		t.Fatal("a change reported for the same counts")
	}
}

// A LAN device blocked on its way out is not "from" the remote's country.
func TestSourceCountry(t *testing.T) {
	for ip, want := range map[string]string{"192.168.1.248": "LAN", "fe80::1": "LAN", "194.180.49.138": "DE", "junk": "DE"} {
		if got := sourceCC(ip, "DE"); got != want {
			t.Errorf("sourceCC(%s) = %s, want %s", ip, got, want)
		}
	}
}

// Plugin rules (Kea's "allow access to DHCP server") come without an
// action: OPNsense passes them.
func TestRuleWithoutActionPasses(t *testing.T) {
	ru, err := ParseRuleUse([]byte(`{"rows":[{"uuid":"x","description":"allow access to DHCP server","action":"","enabled":"1","is_automatic":true}]}`), []byte(`{"stats":{}}`))
	if err != nil || ru[0].Action != "pass" {
		t.Fatalf("%+v %v", ru, err)
	}
}
