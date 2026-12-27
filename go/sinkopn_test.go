package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeNAT is an OPNsense with aliases, port forwards and outbound NAT rules.
type fakeNAT struct {
	mu      sync.Mutex
	calls   []string
	bodies  map[string][]map[string]any // path -> posted bodies
	aliases map[string]string           // name -> uuid
	dnat    []map[string]any            // rows: uuid, descr
	snat    []map[string]any            // rows: uuid, description
	filter  []map[string]any            // rows: uuid, description
	mode    string
	refuse  string // path prefix that answers "failed"
	states  []map[string]any
	stored  map[string]map[string]any // rule uuid -> saved rule
	drop    string                    // field the fake silently drops on save (like an unknown key)
	refuse2 string                    // a second path prefix that answers "failed"
	n       int
}

func (f *fakeNAT) handler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := r.URL.Path
	f.calls = append(f.calls, r.Method+" "+p)
	var body map[string]any
	if b, _ := io.ReadAll(r.Body); len(b) > 0 {
		json.Unmarshal(b, &body)
		f.bodies[p] = append(f.bodies[p], body)
	}
	if f.refuse != "" && strings.HasPrefix(p, f.refuse) || f.refuse2 != "" && strings.HasPrefix(p, f.refuse2) {
		w.Write([]byte(`{"result":"failed","validations":{"rule.target":"bad"}}`))
		return
	}
	switch {
	case strings.HasPrefix(p, "/api/firewall/alias/get_alias_u_u_i_d/"):
		if u := f.aliases[strings.TrimPrefix(p, "/api/firewall/alias/get_alias_u_u_i_d/")]; u != "" {
			json.NewEncoder(w).Encode(map[string]string{"uuid": u})
		} else {
			w.Write([]byte(`[]`))
		}
	case p == "/api/firewall/alias/add_item":
		name := body["alias"].(map[string]any)["name"].(string)
		f.aliases[name] = "alias-" + name
		w.Write([]byte(`{"result":"saved","uuid":"x"}`))
	case strings.HasPrefix(p, "/api/firewall/alias/set_item/"):
		w.Write([]byte(`{"result":"saved"}`))
	case strings.HasPrefix(p, "/api/firewall/alias/del_item/"):
		for n, u := range f.aliases {
			if "/api/firewall/alias/del_item/"+u == p {
				delete(f.aliases, n)
			}
		}
		w.Write([]byte(`{"result":"deleted"}`))
	case p == "/api/firewall/d_nat/search_rule":
		json.NewEncoder(w).Encode(map[string]any{"rows": f.dnat})
	case p == "/api/firewall/d_nat/add_rule" || p == "/api/firewall/source_nat/add_rule" || p == "/api/firewall/filter/add_rule":
		rule := body["rule"].(map[string]any)
		delete(rule, f.drop)
		f.n++
		u := "r" + itoa(f.n)
		f.stored[u] = rule
		if strings.Contains(p, "d_nat") {
			f.dnat = append(f.dnat, map[string]any{"uuid": u, "descr": rule["descr"]})
		} else if strings.Contains(p, "/filter/") {
			f.filter = append(f.filter, map[string]any{"uuid": u, "description": rule["description"]})
		} else {
			f.snat = append(f.snat, map[string]any{"uuid": u, "description": rule["description"]})
		}
		json.NewEncoder(w).Encode(map[string]string{"result": "saved", "uuid": u})
	case strings.HasPrefix(p, "/api/firewall/d_nat/set_rule/"):
		for k, v := range body["rule"].(map[string]any) {
			f.stored[strings.TrimPrefix(p, "/api/firewall/d_nat/set_rule/")][k] = v
		}
		w.Write([]byte(`{"result":"saved"}`))
	case p == "/api/firewall/filter/search_rule":
		json.NewEncoder(w).Encode(map[string]any{"rows": f.filter})
	case strings.HasPrefix(p, "/api/firewall/filter/del_rule/"):
		f.filter = without(f.filter, strings.TrimPrefix(p, "/api/firewall/filter/del_rule/"))
		w.Write([]byte(`{"result":"deleted"}`))
	case strings.HasPrefix(p, "/api/firewall/d_nat/get_rule/") || strings.HasPrefix(p, "/api/firewall/source_nat/get_rule/") || strings.HasPrefix(p, "/api/firewall/filter/get_rule/"):
		rule := map[string]any{}
		for k, v := range f.stored[p[strings.LastIndex(p, "/")+1:]] {
			rule[k] = v
		}
		if v, ok := rule["pass"].(string); ok { // OPNsense answers option fields as {key: {selected}}
			rule["pass"] = map[string]any{"": map[string]int{"selected": 0}, "pass": map[string]int{"selected": b2i(v == "pass")}, "rule": map[string]int{"selected": 0}}
		}
		json.NewEncoder(w).Encode(map[string]any{"rule": rule})
	case strings.HasPrefix(p, "/api/firewall/d_nat/del_rule/"):
		f.dnat = without(f.dnat, strings.TrimPrefix(p, "/api/firewall/d_nat/del_rule/"))
		w.Write([]byte(`{"result":"deleted"}`))
	case p == "/api/firewall/source_nat/get":
		modes := map[string]any{}
		for _, m := range []string{"automatic", "hybrid", "advanced", "disabled"} {
			sel := 0
			if m == f.mode {
				sel = 1
			}
			modes[m] = map[string]int{"selected": sel}
		}
		json.NewEncoder(w).Encode(map[string]any{"filter": map[string]any{"general": map[string]any{"snat_mode": modes}}})
	case p == "/api/firewall/source_nat/search_rule":
		json.NewEncoder(w).Encode(map[string]any{"rows": f.snat})
	case strings.HasPrefix(p, "/api/firewall/source_nat/del_rule/"):
		f.snat = without(f.snat, strings.TrimPrefix(p, "/api/firewall/source_nat/del_rule/"))
		w.Write([]byte(`{"result":"deleted"}`))
	case p == "/api/diagnostics/firewall/query_states":
		json.NewEncoder(w).Encode(map[string]any{"rows": f.states})
	default:
		w.Write([]byte(`{"status":"ok","result":"ok"}`))
	}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func without(rows []map[string]any, uuid string) []map[string]any {
	var out []map[string]any
	for _, r := range rows {
		if r["uuid"] != uuid {
			out = append(out, r)
		}
	}
	return out
}

func (f *fakeNAT) count(call string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c == call || strings.HasPrefix(c, call) && strings.HasSuffix(call, "/") {
			n++
		}
	}
	return n
}

func sinkTestApp(t *testing.T) (*App, *fakeNAT) {
	f := &fakeNAT{bodies: map[string][]map[string]any{}, aliases: map[string]string{}, mode: "hybrid", stored: map[string]map[string]any{}}
	srv := httptest.NewServer(http.HandlerFunc(f.handler))
	t.Cleanup(srv.Close)
	a, _ := newTestApp(t)
	a.opn = NewOPN(srv.URL, "k", "s", false)
	a.sink = &sinkCfg{IP: "192.168.10.5", Port: 8085}
	_, lan, _ := net.ParseCIDR("192.168.10.0/24")
	_, iot, _ := net.ParseCIDR("10.20.0.0/24")
	a.ifnets = []ifNet{{name: "LAN", device: "igc1", net: lan}, {name: "IOT", device: "vlan02", net: iot}}
	a.ifdevs = map[string]string{"lan": "igc1", "opt2": "vlan02"}
	a.fwIPs = map[string]bool{"192.168.10.1": true}
	old := sinkResolve
	sinkResolve = func(context.Context, string) []string { return nil }
	t.Cleanup(func() { sinkResolve = old })
	return a, f
}

func postSink(a *App, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	a.handleSinkhole(w, httptest.NewRequest("POST", "/api/sinkhole", bytes.NewBufferString(body)))
	return w
}

func TestSinkholeFirstDestCreatesObjects(t *testing.T) {
	a, f := sinkTestApp(t)
	f.states = []map[string]any{
		{"id": "a1/c1", "src_addr": "10.20.0.50", "dst_addr": "203.0.113.9", "proto": "tcp", "direction": "in"},
		{"id": "a2/c1", "src_addr": "10.20.0.50", "dst_addr": "198.18.0.1", "proto": "tcp", "direction": "in"},
	}
	if w := postSink(a, `{"ip":"10.20.0.50","dest":"203.0.113.9"}`); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	al := f.bodies["/api/firewall/alias/add_item"]
	if len(al) != 2 {
		t.Fatalf("alias adds: %v", f.calls)
	}
	// the domains' alias first (type host: networks are refused there), then the
	// one the rules use (type network: domain names are refused there) holding it
	dns, main := al[0]["alias"].(map[string]any), al[1]["alias"].(map[string]any)
	if dns["name"] != "fwdash_sink_10_20_0_50_dns" || dns["type"] != "host" || dns["content"] != "" {
		t.Errorf("domains alias %v", dns)
	}
	if main["name"] != "fwdash_sink_10_20_0_50" || main["type"] != "network" || main["content"] != "203.0.113.9\nfwdash_sink_10_20_0_50_dns" {
		t.Errorf("alias %v", main)
	}
	rules := f.bodies["/api/firewall/d_nat/add_rule"]
	if len(rules) != 2 {
		t.Fatalf("port forwards: %d", len(rules))
	}
	byProto := map[string]map[string]any{}
	for _, b := range rules {
		r := b["rule"].(map[string]any)
		byProto[r["protocol"].(string)] = r
	}
	tcp, icmp := byProto["tcp/udp"], byProto["icmp"]
	if tcp == nil || icmp == nil {
		t.Fatalf("protocols %v", byProto)
	}
	for _, r := range []map[string]any{tcp, icmp} {
		if r["interface"] != "opt2" || r["ipprotocol"] != "inet" || r["target"] != "192.168.10.5" || r["log"] != "0" || r["pass"] != "pass" || r["tag"] != "fwdash_sink" ||
			r["source"].(map[string]any)["network"] != "10.20.0.50" || r["destination"].(map[string]any)["network"] != "fwdash_sink_10_20_0_50" {
			t.Errorf("rule %v", r)
		}
	}
	if tcp["local-port"] != "8085" || icmp["local-port"] != "" || tcp["descr"] != "fwdash: sinkhole 10.20.0.50" || icmp["descr"] != "fwdash: sinkhole 10.20.0.50 (ping)" {
		t.Errorf("tcp %v icmp %v", tcp, icmp)
	}
	sn := f.bodies["/api/firewall/source_nat/add_rule"]
	if len(sn) != 1 {
		t.Fatalf("outbound rules: %d", len(sn))
	}
	s := sn[0]["rule"].(map[string]any)
	if s["interface"] != "lan" || s["tagged"] != "fwdash_sink" || s["destination_net"] != "192.168.10.5" || s["target"] != "lanip" || s["protocol"] != "any" || s["description"] != "fwdash: sinkhole return path" {
		t.Errorf("outbound %v", s)
	}
	// replies from the firewall to the sink pass quietly instead of through
	// OPNsense's logged "let out anything from firewall host itself"
	fl := f.bodies["/api/firewall/filter/add_rule"]
	if len(fl) != 1 {
		t.Fatalf("filter rules: %d", len(fl))
	}
	q := fl[0]["rule"].(map[string]any)
	if q["action"] != "pass" || q["quick"] != "1" || q["direction"] != "out" || q["interface"] != "lan" || q["tagged"] != "fwdash_sink" ||
		q["destination_net"] != "192.168.10.5" || q["log"] != "0" || q["protocol"] != "any" || q["description"] != "fwdash: sinkhole quiet return path" {
		t.Errorf("quiet rule %v", q)
	}
	if f.count("POST /api/firewall/filter/apply") != 1 {
		t.Errorf("apply: %v", f.calls)
	}
	if f.count("POST /api/diagnostics/firewall/del_state/a1/c1") != 1 || f.count("POST /api/diagnostics/firewall/del_state/a2/c1") != 0 {
		t.Errorf("states: %v", f.calls)
	}
	if d := a.more.Sinkhole["10.20.0.50"]; len(d) != 1 || d[0].Dest != "203.0.113.9" || d[0].Added == 0 {
		t.Errorf("stored %+v", a.more.Sinkhole)
	}
	if !strings.Contains(a.st.Setting("sinkhole"), "203.0.113.9") {
		t.Error("not saved")
	}

	// a second destination only updates the alias
	if w := postSink(a, `{"ip":"10.20.0.50","dest":"Example.com"}`); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if len(f.bodies["/api/firewall/d_nat/add_rule"]) != 2 || len(f.bodies["/api/firewall/source_nat/add_rule"]) != 1 || len(f.filter) != 1 || len(f.bodies["/api/firewall/alias/add_item"]) != 2 {
		t.Errorf("objects created again: %v", f.calls)
	}
	set := f.bodies["/api/firewall/alias/set_item/alias-fwdash_sink_10_20_0_50_dns"]
	if len(set) != 1 || set[0]["alias"].(map[string]any)["content"] != "example.com" {
		t.Errorf("domains alias update %v", set)
	}
	// with a network too: it goes in the network alias
	postSink(a, `{"ip":"10.20.0.50","dest":"198.18.0.0/15"}`)
	set = f.bodies["/api/firewall/alias/set_item/alias-fwdash_sink_10_20_0_50"]
	if len(set) == 0 || set[len(set)-1]["alias"].(map[string]any)["content"] != "198.18.0.0/15\n203.0.113.9\nfwdash_sink_10_20_0_50_dns" {
		t.Errorf("network alias update %v", set)
	}
	// the same destination again: one entry
	postSink(a, `{"ip":"10.20.0.50","dest":"198.18.0.0/15"}`)
	postSink(a, `{"ip":"10.20.0.50","dest":"example.com."}`)
	if n := len(a.more.Sinkhole["10.20.0.50"]); n != 3 {
		t.Errorf("%d destinations", n)
	}
}

func TestSinkholeLastDestRemovesObjects(t *testing.T) {
	a, f := sinkTestApp(t)
	postSink(a, `{"ip":"10.20.0.50","dest":"203.0.113.9"}`)
	postSink(a, `{"ip":"192.168.10.60","dest":"203.0.113.10"}`)
	if len(f.dnat) != 4 || len(f.snat) != 1 {
		t.Fatalf("setup: %d %d", len(f.dnat), len(f.snat))
	}
	if w := postSink(a, `{"ip":"10.20.0.50","dest":"203.0.113.9","remove":true}`); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if len(f.dnat) != 2 || len(f.snat) != 1 || f.aliases["fwdash_sink_10_20_0_50"] != "" {
		t.Fatalf("after first removal: dnat %v snat %v aliases %v", f.dnat, f.snat, f.aliases)
	}
	if _, ok := a.more.Sinkhole["10.20.0.50"]; ok {
		t.Error("device still listed")
	}
	postSink(a, `{"ip":"192.168.10.60","dest":"203.0.113.10","remove":true}`)
	if len(f.dnat) != 0 || len(f.snat) != 0 || len(f.filter) != 0 || len(f.aliases) != 0 {
		t.Fatalf("after last removal: dnat %v snat %v aliases %v", f.dnat, f.snat, f.aliases)
	}
}

func TestSinkholeRollsBackOnRefusal(t *testing.T) {
	a, f := sinkTestApp(t)
	f.refuse = "/api/firewall/d_nat/add_rule"
	w := postSink(a, `{"ip":"10.20.0.50","dest":"203.0.113.9"}`)
	if w.Code != 502 || !strings.Contains(w.Body.String(), "rule.target") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if len(a.more.Sinkhole) != 0 || strings.Contains(a.st.Setting("sinkhole"), "203.0.113.9") {
		t.Errorf("kept %+v", a.more.Sinkhole)
	}
	if len(f.aliases) != 0 {
		t.Errorf("alias left behind: %v", f.aliases)
	}
}

func TestSinkholeRefusesAutomaticOutboundNAT(t *testing.T) {
	a, f := sinkTestApp(t)
	f.mode = "automatic"
	w := postSink(a, `{"ip":"10.20.0.50","dest":"203.0.113.9"}`)
	if w.Code != 409 || !strings.Contains(w.Body.String(), "outbound NAT is automatic: switch it to hybrid in Firewall → NAT → Outbound") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if len(f.bodies["/api/firewall/alias/add_item"])+len(f.bodies["/api/firewall/d_nat/add_rule"]) != 0 {
		t.Errorf("created objects: %v", f.calls)
	}
}

func TestSinkholeRefusesFirewallAndPublicIP(t *testing.T) {
	a, f := sinkTestApp(t)
	for _, b := range []string{`{"ip":"203.0.113.50","dest":"203.0.113.9"}`, `{"ip":"192.168.10.1","dest":"203.0.113.9"}`, `{"ip":"192.168.10.50","dest":"2001:db8::1"}`, `{"ip":"10.9.9.9","dest":"203.0.113.9"}`} {
		if w := postSink(a, b); w.Code != 400 {
			t.Errorf("%s: %d %s", b, w.Code, w.Body)
		}
	}
	if len(f.calls) != 0 {
		t.Errorf("called OPNsense: %v", f.calls)
	}
	a.sink = nil
	if w := postSink(a, `{"ip":"192.168.10.50","dest":"203.0.113.9"}`); w.Code != 404 {
		t.Errorf("sink off: %d", w.Code)
	}
}

func TestSinkSetupChecksDestFirst(t *testing.T) {
	a, _ := sinkTestApp(t)
	w := httptest.NewRecorder()
	a.handleSinkSetup(w, httptest.NewRequest("GET", "/api/sinkhole/setup?ip=10.20.0.50&dest=2001:db8::1", nil))
	if w.Code != 400 || !strings.Contains(w.Body.String(), "IPv6 is not supported") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	a.handleSinkSetup(w, httptest.NewRequest("GET", "/api/sinkhole/setup?ip=10.20.0.50&dest=example.com", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"deviceIf":"opt2"`) { // no name known yet
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	a.ifkeys = map[string]string{"lan": "LAN", "opt2": "IOT"} // people know it by the name they gave it
	w = httptest.NewRecorder()
	a.handleSinkSetup(w, httptest.NewRequest("GET", "/api/sinkhole/setup?ip=10.20.0.50&dest=example.com", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"deviceIf":"IOT"`) || !strings.Contains(w.Body.String(), `"sinkIf":"LAN"`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

// I2: a rule OPNsense saved without the tag would rewrite all traffic to the docker host
func TestSinkholeRuleSavedWithoutTagIsRemoved(t *testing.T) {
	for _, field := range []string{"tagged", "tag", "pass"} {
		a, f := sinkTestApp(t)
		f.drop = field
		w := postSink(a, `{"ip":"10.20.0.50","dest":"203.0.113.9"}`)
		if w.Code != 502 || !strings.Contains(w.Body.String(), field) {
			t.Fatalf("%s: %d %s", field, w.Code, w.Body)
		}
		if len(f.dnat) != 0 || len(f.snat) != 0 || len(f.aliases) != 0 {
			t.Errorf("%s: left dnat %v snat %v aliases %v", field, f.dnat, f.snat, f.aliases)
		}
	}
}

// I3: an address learned while OPNsense fails is retried, not forgotten
func TestSinkLearnedRetriedAfterFailure(t *testing.T) {
	a, f := sinkTestApp(t)
	postSink(a, `{"ip":"10.20.0.50","dest":"example.com"}`)
	f.refuse = "/api/firewall/alias/set_item/"
	a.mu.Lock()
	a.more.Sinkhole["10.20.0.50"][0].Learned = []string{"203.0.113.77"}
	a.mu.Unlock()
	a.sinkApplyLearned(context.Background(), map[string][]string{"10.20.0.50": {"203.0.113.77"}})
	if !a.sinkDirty["10.20.0.50"] {
		t.Fatal("failed sync not marked for retry")
	}
	f.refuse = ""
	a.sinkRetry(context.Background())
	set := f.bodies["/api/firewall/alias/set_item/alias-fwdash_sink_10_20_0_50"]
	if len(a.sinkDirty) != 0 || len(set) == 0 || !strings.Contains(set[len(set)-1]["alias"].(map[string]any)["content"].(string), "203.0.113.77") {
		t.Fatalf("not retried: dirty %v, sets %v", a.sinkDirty, set)
	}
}

// I4: a refused change rolls back only that device, not another's unsaved learned addresses
func TestSinkholeRollbackKeepsOtherDevices(t *testing.T) {
	a, f := sinkTestApp(t)
	postSink(a, `{"ip":"192.168.10.60","dest":"example.com"}`)
	a.mu.Lock()
	a.more.Sinkhole["192.168.10.60"][0].Learned = []string{"203.0.113.77"} // learned, not saved yet
	a.mu.Unlock()
	f.refuse = "/api/firewall/d_nat/add_rule"
	if w := postSink(a, `{"ip":"10.20.0.50","dest":"203.0.113.9"}`); w.Code != 502 {
		t.Fatalf("%d", w.Code)
	}
	if l := a.more.Sinkhole["192.168.10.60"][0].Learned; len(l) != 1 {
		t.Fatalf("other device lost its learned address: %+v", a.more.Sinkhole)
	}
	if _, ok := a.more.Sinkhole["10.20.0.50"]; ok {
		t.Fatal("refused device kept")
	}
}

// a cleanup that fails too is reported, so leftovers can be found
func TestSinkholeFailedCleanupIsReported(t *testing.T) {
	a, f := sinkTestApp(t)
	f.refuse, f.refuse2 = "/api/firewall/d_nat/add_rule", "/api/firewall/alias/del_item/"
	w := postSink(a, `{"ip":"10.20.0.50","dest":"203.0.113.9"}`)
	if w.Code != 502 || !strings.Contains(w.Body.String(), "cleanup failed") || !strings.Contains(w.Body.String(), "fwdash_sink_10_20_0_50") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

// destinations that would break the device or catch everything
func TestSinkholeRefusesOwnAndBroadDests(t *testing.T) {
	a, f := sinkTestApp(t)
	for _, d := range []string{"192.168.10.1", "192.168.10.5", "0.0.0.0/0", "10.0.0.0/7", "224.0.0.1", "255.255.255.255", "0.0.0.0"} {
		if w := postSink(a, `{"ip":"10.20.0.50","dest":"`+d+`"}`); w.Code != 400 {
			t.Errorf("%s: %d %s", d, w.Code, w.Body)
		}
	}
	if len(f.calls) != 0 {
		t.Errorf("called OPNsense: %v", f.calls)
	}
	w := httptest.NewRecorder()
	a.handleSinkSetup(w, httptest.NewRequest("GET", "/api/sinkhole/setup?ip=nonsense&dest=example.com", nil))
	if w.Code != 400 {
		t.Errorf("setup with a bad ip: %d", w.Code)
	}
}

// rules made before logging was switched off are updated in place
func TestSinkholeQuietsOldLoggedRules(t *testing.T) {
	a, f := sinkTestApp(t)
	postSink(a, `{"ip":"10.20.0.50","dest":"203.0.113.9"}`)
	for _, r := range f.dnat {
		f.stored[r["uuid"].(string)]["log"] = "1"
	}
	f.filter = nil // and the quiet rule did not exist yet
	if err := a.sinkSync(context.Background(), "10.20.0.50"); err != nil {
		t.Fatal(err)
	}
	for _, r := range f.dnat {
		if u := r["uuid"].(string); f.stored[u]["log"] != "0" || f.count("POST /api/firewall/d_nat/set_rule/"+u) != 1 {
			t.Errorf("rule %s log %v", u, f.stored[u]["log"])
		}
	}
	if len(f.filter) != 1 {
		t.Errorf("quiet rule not added: %v", f.filter)
	}
	// nothing left to change: no more writes
	n := len(f.calls)
	a.sinkSync(context.Background(), "10.20.0.50")
	for _, c := range f.calls[n:] {
		if strings.HasPrefix(c, "POST") && !strings.Contains(c, "/alias/") {
			t.Errorf("unneeded write %s", c)
		}
	}
}

// logging of a device's redirected traffic is chosen at setup and can be switched after
func TestSinkholeLoggingPerDevice(t *testing.T) {
	a, f := sinkTestApp(t)
	if w := postSink(a, `{"ip":"10.20.0.50","dest":"203.0.113.9","log":true}`); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for _, b := range f.bodies["/api/firewall/d_nat/add_rule"] {
		if r := b["rule"].(map[string]any); r["log"] != "1" {
			t.Errorf("created without logging: %v", r)
		}
	}
	if !a.more.SinkLog["10.20.0.50"] || !strings.Contains(a.st.Setting("sinkLog"), "10.20.0.50") {
		t.Errorf("choice not kept: %v", a.more.SinkLog)
	}
	// switched off afterwards: no destination needed, both rules updated
	if w := postSink(a, `{"ip":"10.20.0.50","log":false}`); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for _, r := range f.dnat {
		if u := r["uuid"].(string); f.stored[u]["log"] != "0" {
			t.Errorf("rule %s still logs", u)
		}
	}
	if a.more.SinkLog["10.20.0.50"] {
		t.Error("still on")
	}
	// a device without a sinkhole has nothing to switch
	if w := postSink(a, `{"ip":"10.20.0.51","log":true}`); w.Code != 400 {
		t.Errorf("unknown device: %d", w.Code)
	}
	// removing the last destination forgets the choice
	postSink(a, `{"ip":"10.20.0.50","log":true}`)
	postSink(a, `{"ip":"10.20.0.50","dest":"203.0.113.9","remove":true}`)
	if _, ok := a.more.SinkLog["10.20.0.50"]; ok {
		t.Error("choice kept after removal")
	}
}
