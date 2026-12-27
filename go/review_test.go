package main

// What a review of 2.1.0 found: each of these failed before it was fixed.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestNewDeviceDuringAnApprovalIsHeld(t *testing.T) {
	a, f := heldApp(t)
	ctx := context.Background()
	f.arp = append(f.arp, arpRow("192.168.70.20", "00:11:22:00:00:03", "IOT"))
	must(t, a.pollDevices(ctx))
	// while the approval talks to OPNsense, the poll finds another new device
	busy, goOn := make(chan bool), make(chan bool)
	f.mu.Lock()
	f.onSave = func() { busy <- true; <-goOn }
	f.arp = append(f.arp, arpRow("192.168.70.30", "00:11:22:00:00:04", "IOT"))
	f.mu.Unlock()
	done := make(chan error, 2)
	go func() { done <- a.approveDevice(ctx, "00:11:22:00:00:03") }()
	<-busy
	go func() { done <- a.pollDevices(ctx) }()
	time.Sleep(50 * time.Millisecond)
	close(goOn)
	must(t, <-done)
	must(t, <-done)
	if got := f.list(pauseAlias); got != "192.168.70.30" {
		t.Errorf("on OPNsense: %q, want the device found meanwhile", got)
	}
	if !slices.Contains(f.killed, "192.168.70.30") {
		t.Error("its connections are still open")
	}
}

func TestHeldAliasIsCheckedAfterAStart(t *testing.T) {
	a, f := heldApp(t)
	ctx := context.Background()
	f.arp = append(f.arp, arpRow("192.168.70.20", "00:11:22:00:00:03", "IOT"))
	must(t, a.pollDevices(ctx))
	f.fail = true
	if a.setQuarantine(ctx, Quarantine{Nets: []string{"opt2"}}) == nil {
		t.Fatal("OPNsense refused, but nothing is said")
	}
	f.fail = false
	a.loadHeld() // fwdash starts again: nobody waits, but the alias still has one
	must(t, a.pollDevices(ctx))
	if got := f.list(pauseAlias); got != "" {
		t.Errorf("%q stays blocked, and nothing on the page tells", got)
	}
}

func TestHeldKeepsClosingConnections(t *testing.T) {
	a, f := heldApp(t)
	ctx := context.Background()
	f.failKill = true
	f.arp = append(f.arp, arpRow("192.168.70.20", "00:11:22:00:00:03", "IOT"))
	must(t, a.pollDevices(ctx))
	f.failKill = false
	n := len(f.calls)
	must(t, a.pollDevices(ctx))
	if !slices.Contains(f.killed, "192.168.70.20") {
		t.Error("its connections stay open after one failure")
	}
	for _, c := range f.calls[n:] {
		if strings.Contains(c, "set_item") {
			t.Error("the alias is written again for that")
		}
	}
}

func TestHeldTellsWhenTheRuleIsGone(t *testing.T) {
	a, f := heldApp(t)
	f.rules[0]["enabled"] = "0"
	f.arp = append(f.arp, arpRow("192.168.70.20", "00:11:22:00:00:03", "IOT"))
	must(t, a.pollDevices(context.Background()))
	if n := notes(t, a.st, "quarantine"); len(n) != 1 || !strings.Contains(n[0], "It should have no internet") {
		t.Errorf("it says the device has no internet, but the rule is off: %q", n)
	}
}

func TestHoldingBackCanAlwaysBeSwitchedOff(t *testing.T) {
	a, f := heldApp(t)
	f.rules = nil
	w := httptest.NewRecorder()
	a.handleQuarantine(w, httptest.NewRequest("POST", "/api/quarantine", strings.NewReader(`{"on":false,"nets":["opt2"]}`)))
	if w.Code != 200 || a.quar.On {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestHeldAddresses(t *testing.T) {
	held := map[string]Held{"new": {IPs: []string{"192.168.70.20"}}}
	lease := []Lease{{MAC: "new", IP: "192.168.70.20"}, {MAC: "phone", IP: "192.168.70.31"}}
	arp := []ArpEntry{{MAC: "new", IP: "192.168.70.90"}}
	if got := heldAddrs(held, lease, arp)["new"]; !slices.Equal(got, []string{"192.168.70.20", "192.168.70.90"}) {
		t.Errorf("lease and fixed address: %v", got)
	}
	held["new"] = Held{IPs: []string{"192.168.70.20", "192.168.70.90"}}
	if got := heldAddrs(held, lease, nil)["new"]; len(got) != 2 {
		t.Errorf("the ARP table did not come: %v, want both kept", got)
	}
	if got := heldAddrs(held, nil, []ArpEntry{{MAC: "other", IP: "192.168.70.90"}})["new"]; !slices.Equal(got, []string{"192.168.70.20"}) {
		t.Errorf("an address another device has now: %v", got)
	}
	// a Wi-Fi extender answers for the phone behind it
	if got := heldAddrs(held, lease, []ArpEntry{{MAC: "new", IP: "192.168.70.31"}})["new"]; slices.Contains(got, "192.168.70.31") {
		t.Errorf("the known phone behind it is cut off: %v", got)
	}
}

func TestHeldSparesDNSFromDHCP(t *testing.T) {
	a, f := heldApp(t)
	ctx := context.Background()
	a.subnetDNS = ParseSubnetDNS([]byte(`{"rows":[{"subnet":"192.168.70.0/24","option_data.domain_name_servers":"192.168.70.53"}]}`))
	f.arp = append(f.arp, arpRow("192.168.70.53", "00:11:22:00:00:05", "IOT"))
	must(t, a.pollDevices(ctx))
	if got := f.list(pauseAlias); got != "" {
		t.Errorf("the DNS server that DHCP hands out is held back: %q", got)
	}
	// a device that waits moves to an address on your list: it is free
	a.quar.Never = []string{"192.168.70.200"}
	f.arp = append(f.arp, arpRow("192.168.70.20", "00:11:22:00:00:06", "IOT"))
	must(t, a.pollDevices(ctx))
	f.arp[len(f.arp)-1] = arpRow("192.168.70.200", "00:11:22:00:00:06", "IOT")
	must(t, a.pollDevices(ctx))
	if got := f.list(pauseAlias); got != "" || len(a.more.Held) != 0 {
		t.Errorf("on the list of exceptions, but held: %q %v", got, a.more.Held)
	}
}

func TestANewMACWithoutDHCPIsNoProof(t *testing.T) { // on a network where fwdash sees no DHCP, every device looks fixed
	a, f := heldApp(t)
	ctx := context.Background()
	a.quar.On = false
	f.arp = append(f.arp, arpRow("192.168.70.48", "02:00:00:00:00:01", "IOT"))
	must(t, a.pollDevices(ctx))
	a.quar.On = true
	f.arp[len(f.arp)-1] = arpRow("192.168.70.48", "02:00:00:00:00:02", "IOT")
	must(t, a.pollDevices(ctx))
	if len(a.more.Held) != 1 {
		t.Error("another phone on the address of one that left gets internet")
	}
}

func TestABrokenDeviceTableStopsThePoll(t *testing.T) {
	a, f := heldApp(t)
	_, err := a.st.db.Exec(`ALTER TABLE devices RENAME TO gone`)
	must(t, err)
	f.arp = append(f.arp, arpRow("192.168.70.20", "00:11:22:00:00:03", "IOT"))
	if a.pollDevices(context.Background()) == nil {
		t.Error("the known devices could not be read, and nobody hears of it")
	}
	if got := f.list(pauseAlias); got != "" {
		t.Errorf("held without knowing who is new: %q", got)
	}
}

func TestNewSubnetIsLookedUp(t *testing.T) {
	a, f := heldApp(t)
	a.ifnets = slices.DeleteFunc(a.ifnets, func(n ifNet) bool { return n.name == "IOT" }) // its network was just changed
	f.arp = append(f.arp, arpRow("192.168.70.20", "00:11:22:00:00:03", "IOT"))
	must(t, a.pollDevices(context.Background()))
	if len(a.more.Held) != 1 {
		t.Error("a device on a network fwdash does not have yet gets internet")
	}
}

func TestScheduleHoldsRightAfterAStart(t *testing.T) {
	a, f := heldApp(t)
	ctx := context.Background()
	now := time.Now()
	a.more.Schedules = []PauseSchedule{{ID: "s", Enabled: true, IP: "192.168.1.10", MAC: "00:11:22:00:00:01", Days: []int{0, 1, 2, 3, 4, 5, 6}, From: now.Add(-time.Hour).Format("15:04"), To: now.Add(time.Hour).Format("15:04")}}
	f.arp = append(f.arp, arpRow("192.168.70.20", "00:11:22:00:00:03", "IOT"))
	must(t, a.pollDevices(ctx)) // before the schedules ran
	if got := f.list(pauseAlias); !strings.Contains(got, "192.168.1.10") {
		t.Errorf("a device paused by a schedule gets internet for a moment: %q", got)
	}
}

func TestActPathIsExact(t *testing.T) {
	for p, want := range map[string]bool{actPath + strings.Repeat("a", 32): true, actPath + "x/y": false, "/api%2Fact%2F..%2F..%2Fjs%2Fmain.js": false, actPath + "%2e%2e%2fstate": false, "/api/state": false} {
		if got := isAct(httptest.NewRequest("GET", p, nil)); got != want {
			t.Errorf("%s: %v", p, got)
		}
	}
}

func TestTryingAKeyKeepsTheOther(t *testing.T) {
	a := testApp(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(429) }))
	defer srv.Close()
	defer func(old string) { repAPI = old }(repAPI)
	repAPI = srv.URL
	must(t, a.setReputationKey(strings.Repeat("a", 80)))
	w := httptest.NewRecorder()
	a.handleReputation(w, httptest.NewRequest("POST", "/api/reputation", strings.NewReader(`{"key":"`+strings.Repeat("b", 80)+`"}`)))
	if w.Code != 400 || !a.rep.until.IsZero() {
		t.Errorf("%d; the key in use has to wait until %v", w.Code, a.rep.until)
	}
}

func TestWhyWithGatewaysTunnelsAndDoubt(t *testing.T) {
	f := newFakeSense()
	f.aliases = map[string]string{"crowdsec_blocklists": "", "server_name": "nas.example.com"}
	deny := rule("Default deny / state violation rule", "block", "", "in", "", "")
	deny["quick"], deny["is_automatic"] = false, true
	f.rules = []map[string]any{deny,
		rule("CrowdSec out", "block", "", "out", "any", "crowdsec_blocklists"),
		rule("my evenings", "pass", "lan", "in", "any", "198.51.100.7", "sched", "evening"),
		rule("by the gateway", "pass", "opt2", "in", "any", "any", "gateway", "WAN_PPPOE"),
		rule("site", "pass", "opt3", "in", "any", "192.168.1.80")}
	f.dnat = []map[string]any{{"descr": "by name", "interface": "wan", "protocol": "tcp", "destination.network": "wanip", "destination.port": "8080", "target": "server_name", "local-port": "80"}}
	f.refs = map[string][]string{"198.51.100.66": {"crowdsec_blocklists"}}
	a := featureApp(t, f)
	f.routes = []map[string]any{{"identifier": "opt3", "routes": []string{"192.168.50.0/24", "10.9.0.2"}}, {"identifier": "wan", "routes": []string{"default", "8.8.8.8"}}}
	for _, c := range []struct {
		src, dst       string
		port           int
		verdict, title string
	}{
		{"192.168.70.10", "198.51.100.5", 443, "allowed", ""},
		{"192.168.70.10", "198.51.100.66", 443, "blocked", "CrowdSec"},      // going out is checked too
		{"192.168.70.10", "192.168.1.10", 443, "blocked", "gateway"},        // it is sent out to the internet
		{"192.168.1.10", "198.51.100.7", 443, "unsure", "Probably"},         // the schedule may allow it now
		{"192.168.1.10", "198.51.100.8", 443, "blocked", "No rule"},         //
		{"192.168.50.9", "192.168.1.80", 443, "allowed", ""},                // a site behind the tunnel
		{"192.168.50.9", "192.168.1.10", 443, "blocked", "No rule"},         //
		{"172.20.0.9", "192.168.1.80", 443, "unsure", ""},                   // on no network we know
		{"198.51.100.20", "192.168.1.80", 80, "blocked", "No port forward"}, // the list with the name does not hold it
	} {
		y, err := a.why(context.Background(), c.src, c.dst, "tcp", c.port)
		must(t, err)
		if y.Verdict != c.verdict || !strings.Contains(y.Title, c.title) {
			t.Errorf("%s → %s %d: %s %q, want %s %q\n%+v", c.src, c.dst, c.port, y.Verdict, y.Title, c.verdict, c.title, y.Steps)
		}
	}
	f.refs["192.168.1.80"] = []string{"server_name"}
	if y, err := a.why(context.Background(), "198.51.100.20", "192.168.1.80", "tcp", 80); err != nil || y.Verdict == "blocked" && strings.Contains(y.Title, "No port forward") {
		t.Errorf("a port forward to a name leads there: %+v %v", y, err)
	}
	f.rules = f.rules[1:] // an OPNsense that does not tell its own rules
	if y, err := a.why(context.Background(), "192.168.1.10", "198.51.100.8", "tcp", 443); err != nil || y.Verdict != "unsure" {
		t.Errorf("no rule, and no default either: %+v %v", y, err)
	}
}
