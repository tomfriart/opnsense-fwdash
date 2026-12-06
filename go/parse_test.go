package main

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseFw(t *testing.T) {
	var rows []json.RawMessage
	if err := json.Unmarshal(fixture(t, "fwlog.json"), &rows); err != nil {
		t.Fatal(err)
	}
	ifn := map[string]string{"vlan0.20": "WAN", "em0": "LAN", "vlan0.666": "LXC"}
	var blocks int
	for _, r := range rows {
		ev, ok := ParseFw(r, ifn, time.Now())
		if !ok {
			t.Fatalf("not parsed: %s", r)
		}
		if ev.Action != "pass" && ev.Action != "block" {
			t.Errorf("action %q", ev.Action)
		}
		if ev.Iface == "vlan0.20" {
			t.Errorf("interface not mapped to its name")
		}
		if ev.Rule == "" || ev.Src == "" || ev.Proto == "" {
			t.Errorf("missing fields: %+v", ev)
		}
		if ev.Action == "block" {
			blocks++
		}
	}
	if blocks == 0 {
		t.Error("expected at least one block in fixture")
	}
	if _, ok := ParseFw([]byte(`{"foo":1}`), ifn, time.Now()); ok {
		t.Error("junk should not parse")
	}
	ev, _ := ParseFw([]byte(`{"action":"block","src":"192.168.1.5","dst":"8.8.8.8","interface":"em0","protoname":"udp","dstport":"53"}`), ifn, time.Now())
	if ev.RemoteIP() != "8.8.8.8" || ev.Dport != 53 || ev.Iface != "LAN" {
		t.Errorf("remote/port/iface wrong: %+v", ev)
	}
}

func TestParseAlerts(t *testing.T) {
	al, err := ParseAlerts(fixture(t, "ids_post.json"), map[string]string{"em0": "LAN"})
	if err != nil {
		t.Fatal(err)
	}
	if len(al) == 0 {
		t.Fatal("no alerts parsed")
	}
	for i, a := range al {
		if a.SID == 0 || a.Sig == "" || a.Key == "" || a.TS == 0 {
			t.Errorf("incomplete alert: %+v", a)
		}
		if i > 0 && al[i-1].TS > a.TS {
			t.Error("alerts not sorted oldest first")
		}
	}
	if al[0].Iface != "LAN" {
		t.Errorf("iface not mapped: %q", al[0].Iface)
	}
	if SevFromRule("Major") != "High" || SevFromRule("Minor") != "Med" || SevFromRule("Informational") != "Low" {
		t.Error("severity mapping")
	}
}

func TestParseBlockedInverted(t *testing.T) {
	b, err := ParseBlocked(fixture(t, "alias.json"), fixture(t, "rules.json"))
	if err != nil {
		t.Fatal(err)
	}
	// the real config: block everything NOT in the alias (BE)
	if b.Mode != "allow" {
		t.Fatalf("mode = %q, want allow", b.Mode)
	}
	if len(b.Countries) != 1 || b.Countries[0] != "BE" {
		t.Errorf("countries = %v", b.Countries)
	}
	if b.IsBlocked("BE") || !b.IsBlocked("RU") || !b.IsBlocked("US") || b.IsBlocked("LAN") {
		t.Error("IsBlocked wrong for allow-list")
	}
	if len(b.Rules) == 0 || b.Hits == 0 {
		t.Errorf("rules/hits missing: %+v", b)
	}

	deny, _ := ParseBlocked(
		[]byte(`{"rows":[{"name":"bad","type":"geoip","content":"RU\nCN","enabled":"1"}]}`),
		[]byte(`{"rows":[{"enabled":"1","action":"block","description":"x","source_net":"bad","source_not":"0"}]}`))
	if deny.Mode != "deny" || !deny.IsBlocked("CN") || deny.IsBlocked("BE") {
		t.Errorf("deny-list wrong: %+v", deny)
	}
}

func TestParseTop(t *testing.T) {
	ts, err := ParseTop(fixture(t, "top_lan.json"), map[string]string{"lan": "LAN", "opt2": "IOT"}, map[string]bool{"192.168.1.1": true})
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) == 0 {
		t.Fatal("no talkers")
	}
	for _, x := range ts {
		if x.IP == "192.168.1.1" {
			t.Error("firewall address should be skipped")
		}
		if x.Iface != "LAN" && x.Iface != "IOT" {
			t.Errorf("iface %q", x.Iface)
		}
	}
}

func TestParseWGKeaGateways(t *testing.T) {
	peers, err := ParseWG(fixture(t, "wg.json"))
	if err != nil || len(peers) == 0 {
		t.Fatalf("wg: %v %d", err, len(peers))
	}
	online := 0
	for _, p := range peers {
		if p.Online {
			online++
			if p.HSAge < 0 {
				t.Errorf("online peer without handshake age: %+v", p)
			}
		}
	}
	if online == 0 {
		t.Error("expected an online peer")
	}
	leases, err := ParseKea(fixture(t, "kea.json"))
	if err != nil || len(leases) == 0 {
		t.Fatalf("kea: %v", err)
	}
	if leases[0].MAC == "" || leases[0].Vendor == "" {
		t.Errorf("lease: %+v", leases[0])
	}
	gws, err := ParseGateways(fixture(t, "gw.json"))
	if err != nil || len(gws) == 0 {
		t.Fatal(err)
	}
	if gws[0].Delay <= 0 || gws[0].Loss != 0 || !gws[0].Online {
		t.Errorf("gateway: %+v", gws[0])
	}
}

func TestQuietHours(t *testing.T) {
	cfg := NotifySettings{QuietFrom: "23:00", QuietTo: "07:00"}
	at := func(h, m int) time.Time { return time.Date(2026, 1, 1, h, m, 0, 0, time.Local) }
	if !inQuiet(cfg, at(23, 30)) || !inQuiet(cfg, at(3, 0)) || inQuiet(cfg, at(7, 0)) || inQuiet(cfg, at(12, 0)) {
		t.Error("overnight quiet hours wrong")
	}
	cfg = NotifySettings{QuietFrom: "13:00", QuietTo: "14:00"}
	if !inQuiet(cfg, at(13, 30)) || inQuiet(cfg, at(14, 30)) {
		t.Error("daytime quiet hours wrong")
	}
}

func TestArpMerge(t *testing.T) {
	arp, err := ParseArp(fixture(t, "arp.json"))
	if err != nil || len(arp) == 0 {
		t.Fatalf("arp: %v", err)
	}
	leases, _ := ParseKea(fixture(t, "kea.json"))
	merged, present := MergeArp(leases, arp)
	if len(merged) <= len(leases) {
		t.Error("expected static-IP devices to be added from ARP")
	}
	found := false
	for _, l := range merged {
		if l.IP == "192.168.1.248" {
			found = true
		}
	}
	if !found || len(present) == 0 {
		t.Error("NAS from ARP missing")
	}
}

func TestParseTopDirection(t *testing.T) {
	// a host downloading 40 Mbit/s: iftop reports it as rate_bits_in
	raw := []byte(`{"lan":{"records":[{"address":"192.168.1.248","rate_bits_in":40000000,"rate_bits_out":100000,"details":[]}]}}`)
	got, err := ParseTop(raw, map[string]string{"lan": "LAN"}, nil)
	if err != nil || len(got) != 1 {
		t.Fatalf("%v %v", got, err)
	}
	if got[0].Down != 40000000 || got[0].Up != 100000 {
		t.Fatalf("direction swapped: down=%d up=%d", got[0].Down, got[0].Up)
	}
}
