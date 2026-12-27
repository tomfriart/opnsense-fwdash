package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSense is an OPNsense with a few devices, aliases and rules. All addresses are made up.
type fakeSense struct {
	mu        sync.Mutex
	arp       []map[string]any
	kea       []map[string]any
	aliases   map[string]string // name -> content; the uuid is "u-<name>"
	rules     []map[string]any
	dnat      []map[string]any
	refs      map[string][]string // address -> aliases that hold it
	fail      bool                // refuses to save
	failKill  bool                // refuses to close connections
	failApply bool                // saves, but cannot apply
	onSave    func()              // runs once, while an alias is being saved
	routes    []map[string]any
	killed    []string
	calls     []string
}

func newFakeSense() *fakeSense {
	return &fakeSense{aliases: map[string]string{}, refs: map[string][]string{}}
}

func (f *fakeSense) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, _ := io.ReadAll(r.Body)
	p := r.URL.Path
	f.calls = append(f.calls, r.Method+" "+p)
	out := func(v any) { json.NewEncoder(w).Encode(v) }
	rows := func(v any) { out(map[string]any{"rows": v}) }
	switch {
	case f.failApply && (strings.HasSuffix(p, "/reconfigure") || strings.HasSuffix(p, "/filter/apply")):
		w.WriteHeader(500)
	case p == "/api/diagnostics/interface/search_arp":
		rows(f.arp)
	case p == "/api/kea/leases4/search":
		rows(f.kea)
	case strings.HasPrefix(p, "/api/firewall/alias/get_alias_u_u_i_d/"):
		n := strings.TrimPrefix(p, "/api/firewall/alias/get_alias_u_u_i_d/")
		if _, ok := f.aliases[n]; ok {
			out(map[string]string{"uuid": "u-" + n})
		} else {
			w.Write([]byte("[]"))
		}
	case strings.HasPrefix(p, "/api/firewall/alias/get_item/"):
		content := map[string]any{}
		for _, x := range strings.Fields(f.aliases[strings.TrimPrefix(p, "/api/firewall/alias/get_item/u-")]) {
			content[x] = map[string]any{"value": x, "selected": 1}
		}
		out(map[string]any{"alias": map[string]any{"content": content}})
	case strings.HasPrefix(p, "/api/firewall/alias/set_item/"):
		if h := f.onSave; h != nil {
			f.onSave = nil
			f.mu.Unlock()
			h()
			f.mu.Lock()
		}
		if f.fail {
			out(map[string]string{"result": "failed"})
			return
		}
		var q struct {
			Alias struct {
				Content string `json:"content"`
			} `json:"alias"`
		}
		json.Unmarshal(b, &q)
		f.aliases[strings.TrimPrefix(p, "/api/firewall/alias/set_item/u-")] = q.Alias.Content
		out(map[string]string{"result": "saved"})
	case p == "/api/diagnostics/firewall/kill_states":
		if f.failKill {
			w.WriteHeader(500)
			return
		}
		var q map[string]string
		json.Unmarshal(b, &q)
		f.killed = append(f.killed, q["filter"])
		out(map[string]string{})
	case p == "/api/interfaces/overview/interfaces_info":
		rows(f.routes)
	case p == "/api/firewall/filter/search_rule":
		rows(f.rules)
	case p == "/api/firewall/d_nat/search_rule":
		rows(f.dnat)
	case p == "/api/firewall/alias/search_item":
		list := []map[string]any{}
		for n, c := range f.aliases {
			typ := "host"
			switch {
			case strings.HasPrefix(n, "geo"):
				typ = "geoip"
			case strings.HasPrefix(n, "port"):
				typ = "port"
			}
			list = append(list, map[string]any{"name": n, "type": typ, "enabled": "1", "content": c})
		}
		rows(list)
	case p == "/api/firewall/group/search_item":
		rows([]map[string]any{{"ifname": "wireguard", "members": ""}, {"ifname": "inside", "members": "lan,opt2"}})
	case p == "/api/firewall/alias_util/find_references":
		var q map[string]string
		json.Unmarshal(b, &q)
		out(map[string]any{"status": "ok", "matches": f.refs[q["ip"]]})
	default:
		out(map[string]any{"status": "ok"})
	}
}

func (f *fakeSense) list(alias string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.aliases[alias]
}

func arpRow(ip, mac, iface string) map[string]any {
	return map[string]any{"ip": ip, "mac": mac, "hostname": "", "intf_description": iface, "manufacturer": ""}
}

func cidr(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

// featureApp is an app at a fake OPNsense with LAN, IOT, a WireGuard tunnel and WAN.
func featureApp(t *testing.T, f *fakeSense) *App {
	t.Helper()
	a := testApp(t)
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	a.opn = NewOPN(srv.URL, "k", "s", false)
	a.ifnets = []ifNet{{"LAN", "em0", cidr("192.168.1.0/24"), "192.168.1.1"}, {"IOT", "vlan0.70", cidr("192.168.70.0/24"), "192.168.70.1"},
		{"Tunnel", "wg1", cidr("10.9.0.0/24"), "10.9.0.1"}, {"WAN", "em1", cidr("203.0.113.0/24"), "203.0.113.7"}}
	a.ifkeys = map[string]string{"lan": "LAN", "opt2": "IOT", "opt3": "Tunnel", "wan": "WAN"}
	a.ifdevs = map[string]string{"lan": "em0", "opt2": "vlan0.70", "opt3": "wg1", "wan": "em1"}
	a.fwIPs = map[string]bool{"192.168.1.1": true, "192.168.70.1": true, "10.9.0.1": true, "203.0.113.7": true}
	return a
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// ---------- new devices ----------

func heldApp(t *testing.T) (*App, *fakeSense) {
	f := newFakeSense()
	f.aliases[pauseAlias], f.aliases[lanNetsAlias] = "", "192.168.0.0/16"
	f.rules = []map[string]any{{"uuid": "r1", "enabled": "1", "description": pauseRuleDesc, "action": "block", "quick": "1", "interface": "lan,opt2", "direction": "in", "source_net": pauseAlias, "destination_net": lanNetsAlias, "destination_not": "1"}}
	f.arp = []map[string]any{arpRow("192.168.1.10", "00:11:22:00:00:01", "LAN"), arpRow("192.168.70.10", "00:11:22:00:00:02", "IOT")}
	a := featureApp(t, f)
	must(t, a.pollDevices(context.Background())) // these are known
	must(t, a.setQuarantine(context.Background(), Quarantine{On: true, Nets: []string{"opt2"}, Never: []string{}}))
	return a, f
}

func TestNewDeviceIsHeldUntilApproved(t *testing.T) {
	a, f := heldApp(t)
	ctx := context.Background()
	mac := "00:11:22:00:00:03"
	f.arp = append(f.arp, arpRow("192.168.70.20", mac, "IOT"), arpRow("192.168.1.20", "00:11:22:00:00:04", "LAN"))
	must(t, a.pollDevices(ctx))
	if got := f.list(pauseAlias); got != "192.168.70.20" {
		t.Fatalf("held on OPNsense: %q, want only the new device on IOT", got)
	}
	if !slices.Contains(f.killed, "192.168.70.20") {
		t.Error("its open connections were not closed")
	}
	if n := notes(t, a.st, "quarantine"); len(n) != 1 || !strings.Contains(n[0], "192.168.70.20") {
		t.Errorf("notifications of a held device: %q", n)
	}
	if n := notes(t, a.st, "new_device"); len(n) != 1 || !strings.Contains(n[0], "192.168.1.20") {
		t.Errorf("the one on LAN is only told: %q", n)
	}
	// it takes a second address: that one is held back too
	f.arp = append(f.arp, arpRow("192.168.70.21", mac, "IOT"))
	must(t, a.pollDevices(ctx))
	if got := f.list(pauseAlias); got != "192.168.70.20\n192.168.70.21" {
		t.Errorf("after a second address: %q", got)
	}
	// a restart of fwdash forgets nothing
	a.more.Held = nil
	a.loadHeld()
	if len(a.more.Held) != 1 || !a.quar.On {
		t.Fatalf("after a restart: %+v %+v", a.more.Held, a.quar)
	}
	must(t, a.approveDevice(ctx, mac))
	if got := f.list(pauseAlias); got != "" {
		t.Errorf("after approving: %q", got)
	}
	must(t, a.pollDevices(ctx))
	if got := f.list(pauseAlias); got != "" || len(a.more.Held) != 0 {
		t.Errorf("an approved device is held again: %q", got)
	}
}

func TestHeldDevicesThatStayFree(t *testing.T) {
	a, f := heldApp(t)
	ctx := context.Background()
	a.dnsServers = map[string]bool{"192.168.70.53": true}
	must(t, a.setQuarantine(ctx, Quarantine{On: true, Nets: []string{"opt2", "lan"}, Never: []string{"192.168.70.128/25", "00:11:22:00:00:99"}}))
	f.kea = []map[string]any{{"address": "192.168.1.10", "hwaddr": "00:11:22:00:00:01", "if_descr": "LAN", "state": 0}}
	// a container with a made-up MAC, known; it starts again with another one
	f.arp = append(f.arp, arpRow("192.168.1.48", "02:00:00:00:00:01", "LAN"))
	a.quar.On = false
	must(t, a.pollDevices(ctx))
	a.quar.On = true
	f.arp = append(f.arp[:len(f.arp)-1], arpRow("192.168.1.48", "02:00:00:00:00:02", "LAN"), arpRow("192.168.70.53", "00:11:22:00:00:05", "IOT"),
		arpRow("192.168.70.200", "00:11:22:00:00:06", "IOT"), arpRow("192.168.70.30", "00:11:22:00:00:99", "IOT"))
	must(t, a.pollDevices(ctx))
	if got := f.list(pauseAlias); got != "" {
		t.Errorf("held: %q, want none", got)
	}
	// the same trick with the address of a machine that is still there does not work
	f.arp = append(f.arp, arpRow("192.168.1.48", "02:00:00:00:00:07", "LAN"))
	must(t, a.pollDevices(ctx))
	if len(a.more.Held) != 1 {
		t.Errorf("a stranger on a used address is not held: %+v", a.more.Held)
	}
}

func TestHeldWhenOPNsenseFails(t *testing.T) {
	a, f := heldApp(t)
	ctx := context.Background()
	f.fail = true
	f.arp = append(f.arp, arpRow("192.168.70.20", "00:11:22:00:00:03", "IOT"))
	must(t, a.pollDevices(ctx))
	if n := notes(t, a.st, "quarantine"); len(n) != 1 || !strings.Contains(n[0], "could not be updated") {
		t.Errorf("the notification hides that it failed: %q", n)
	}
	f.fail = false
	must(t, a.pollDevices(ctx))
	if got := f.list(pauseAlias); got != "192.168.70.20" || a.heldErr != "" {
		t.Errorf("not tried again: %q %q", got, a.heldErr)
	}
	// approving while OPNsense refuses leaves it waiting
	f.fail = true
	if a.approveDevice(ctx, "00:11:22:00:00:03") == nil || len(a.more.Held) != 1 {
		t.Error("approved although OPNsense refused")
	}
}

func TestQuarantineOffFreesEveryone(t *testing.T) {
	a, f := heldApp(t)
	ctx := context.Background()
	f.arp = append(f.arp, arpRow("192.168.70.20", "00:11:22:00:00:03", "IOT"))
	must(t, a.pollDevices(ctx))
	a.more.Paused["192.168.1.10"] = 0 // paused by hand: stays
	must(t, a.setQuarantine(ctx, Quarantine{Nets: []string{"opt2"}}))
	if got := f.list(pauseAlias); got != "192.168.1.10" || len(a.more.Held) != 0 {
		t.Errorf("after switching off: %q, %d waiting", got, len(a.more.Held))
	}
}

func TestQuarantineSettings(t *testing.T) {
	a, f := heldApp(t)
	post := func(body string) (int, string) {
		w := httptest.NewRecorder()
		a.handleQuarantine(w, httptest.NewRequest("POST", "/api/quarantine", strings.NewReader(body)))
		return w.Code, w.Body.String()
	}
	w := httptest.NewRecorder()
	a.handleQuarantine(w, httptest.NewRequest("GET", "/api/quarantine", nil))
	if b := w.Body.String(); !strings.Contains(b, `"name":"IOT","covered":true`) || strings.Contains(b, "Tunnel") || strings.Contains(b, "WAN") {
		t.Errorf("networks to choose from: %s", b)
	}
	for body, want := range map[string]int{
		`{"on":true,"nets":[]}`:                                                    400,
		`{"on":true,"nets":["opt2"],"never":["nonsense"]}`:                         400,
		`{"on":true,"nets":["opt2"],"never":["192.168.70.9","00-11-22-AA-BB-CC"]}`: 200,
	} {
		if code, b := post(body); code != want {
			t.Errorf("%s: %d %s", body, code, b)
		}
	}
	if !slices.Contains(a.quar.Never, "00:11:22:aa:bb:cc") {
		t.Errorf("exceptions: %v", a.quar.Never)
	}
	f.rules[0]["interface"] = "lan"
	if code, b := post(`{"on":true,"nets":["opt2"]}`); code != 400 || !strings.Contains(b, "does not cover IOT") {
		t.Errorf("a network without the rule: %d %s", code, b)
	}
	f.rules = nil
	if code, _ := post(`{"on":true,"nets":["opt2"]}`); code == 200 {
		t.Error("switched on without the rule")
	}
}

// ---------- buttons in notifications ----------

func TestButtonsWorkOnceAndOnlyByPost(t *testing.T) {
	a, f := heldApp(t)
	ctx := context.Background()
	f.aliases[blocklistAlias] = "198.51.100.1"
	var mu sync.Mutex
	var heads []string
	ntfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		heads = append(heads, r.Header.Get("Actions"))
		mu.Unlock()
	}))
	defer ntfy.Close()
	a.notif.cfg.NtfyURL, a.notif.cfg.FwdashURL, a.notif.cfg.QuietOff = ntfy.URL+"/topic", "http://192.168.1.2:8084", true
	acts := a.blockButton(ctx, "198.51.100.66")
	if len(acts) != 1 {
		t.Fatalf("buttons for a sender: %+v", acts)
	}
	for _, own := range []string{"192.168.1.10", "203.0.113.7", "nonsense"} {
		if len(a.blockButton(ctx, own)) != 0 {
			t.Errorf("a button to block %s", own)
		}
	}
	a.notif.Fire("threat_high", "k", "Threat", "text", true, acts...)
	a.notif.deliverDue(ctx, time.Now())
	if !waitFor(func() bool { mu.Lock(); defer mu.Unlock(); return len(heads) > 0 }) {
		t.Fatal("nothing was sent")
	}
	head := heads[0]
	if !strings.HasPrefix(head, `http, "Block 198.51.100.66", "http://192.168.1.2:8084/api/act/`) || !strings.HasSuffix(head, `", method=POST, clear=true`) {
		t.Fatalf("Actions header: %s", head)
	}
	path := strings.Split(strings.Split(head, `"http://192.168.1.2:8084`)[1], `"`)[0]
	au := newAuth(t.TempDir(), "", false, time.Minute)
	au.next = a.Routes(http.NotFoundHandler())
	h := newGuard(au, "")
	call := func(method, path string) int {
		r := httptest.NewRequest(method, "http://192.168.1.2:8084"+path, nil)
		r.Header.Set("Origin", "https://ntfy.example.com")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	var stored int
	a.st.db.QueryRow(`SELECT COUNT(*) FROM act_codes WHERE hash=?`, strings.TrimPrefix(path, actPath)).Scan(&stored)
	if stored != 0 {
		t.Error("the code itself is in the database")
	}
	if c := call("GET", path); c != 405 || strings.Contains(f.list(blocklistAlias), "198.51.100.66") {
		t.Errorf("opening the address: %d", c)
	}
	f.fail = true
	if c := call("POST", path); c != 502 {
		t.Errorf("OPNsense refuses: %d", c)
	}
	f.fail = false
	if c := call("POST", path); c != 200 || !strings.Contains(f.list(blocklistAlias), "198.51.100.66") {
		t.Errorf("the button: %d, list %q", c, f.list(blocklistAlias))
	}
	if c := call("POST", path); c != 410 {
		t.Errorf("a second time: %d", c)
	}
	if c := call("POST", actPath+strings.Repeat("0", 32)); c != 410 {
		t.Errorf("a guessed code: %d", c)
	}
	if c := call("POST", "/api/block"); c == 200 {
		t.Error("another site reaches the rest of the API")
	}
	old, err := a.st.newCode(acts[0], time.Now().Add(-actLife-time.Minute))
	must(t, err)
	if c := call("POST", actPath+old); c != 410 {
		t.Errorf("a day later: %d", c)
	}
}

func TestFwdashAddressIsChecked(t *testing.T) {
	a := testApp(t)
	a.notif.hostOK = func(h string) bool { return !strings.Contains(h, "other") }
	for in, ok := range map[string]bool{"": true, "http://192.168.1.2:8084": true, "https://fwdash.example.com/": true, "http://other.example.com": false,
		"192.168.1.2:8084": false, "javascript:alert(1)": false, "http://192.168.1.2/x": false, "http://a:b@192.168.1.2": false, `http://192.168.1.2";x`: false} {
		cfg := a.notif.Settings()
		cfg.FwdashURL = in
		if err := a.notif.Save(cfg); (err == nil) != ok {
			t.Errorf("%q: %v", in, err)
		}
	}
}

// ---------- reputation ----------

func TestReputation(t *testing.T) {
	a := testApp(t)
	code, asked := 200, []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Query().Get("ipAddress"))
		if r.Header.Get("Key") != strings.Repeat("a", 80) {
			w.WriteHeader(401)
			return
		}
		if code != 200 {
			w.Header().Set("Retry-After", "600")
			w.WriteHeader(code)
			return
		}
		w.Header().Set("X-RateLimit-Limit", "1000")
		w.Header().Set("X-RateLimit-Remaining", "998")
		fmt.Fprint(w, `{"data":{"ipAddress":"198.51.100.5","isWhitelisted":null,"abuseConfidenceScore":87,"usageType":"Data Center/Web Hosting/Transit","isp":"Example","domain":"example.com","isTor":false,"totalReports":42,"numDistinctUsers":9,"lastReportedAt":"2026-12-01T10:00:00+00:00"}}`)
	}))
	defer srv.Close()
	old := repAPI
	repAPI = srv.URL
	defer func() { repAPI = old }()
	do := func(method, q, body string) (int, string) {
		w := httptest.NewRecorder()
		a.handleReputation(w, httptest.NewRequest(method, "/api/reputation"+q, strings.NewReader(body)))
		return w.Code, w.Body.String()
	}
	key := strings.Repeat("a", 80)
	if c, _ := do("GET", "?ip=198.51.100.5", ""); c == 200 || len(asked) != 0 {
		t.Errorf("without an account: %d, asked %v", c, asked)
	}
	if c, b := do("POST", "", `{"key":"`+strings.Repeat("b", 80)+`"}`); c != 400 || a.more.RepOn {
		t.Errorf("a wrong key: %d %s", c, b)
	}
	if c, b := do("POST", "", `{"key":"`+key+`"}`); c != 200 || !a.more.RepOn || strings.Contains(b, key) {
		t.Errorf("a good key: %d %s", c, b)
	}
	asked = nil
	for range 2 {
		if c, b := do("GET", "?ip=198.51.100.5", ""); c != 200 || !strings.Contains(b, `"score":87`) || !strings.Contains(b, `"reports":42`) {
			t.Errorf("an address: %d %s", c, b)
		}
	}
	if len(asked) != 1 {
		t.Errorf("asked %v, want once a day", asked)
	}
	if c, _ := do("GET", "?ip=192.168.1.10", ""); c != 400 || len(asked) != 1 {
		t.Error("an address of your own network was sent")
	}
	code = 429
	do("GET", "?ip=198.51.100.6", "")
	if c, b := do("GET", "?ip=198.51.100.7", ""); c == 200 || len(asked) != 2 || !strings.Contains(b, "used up") {
		t.Errorf("after the limit: %d %s, asked %v", c, b, asked)
	}
	if c, _ := do("POST", "", `{"remove":true}`); c != 200 || a.more.RepOn || a.st.Setting(repKey) != "" {
		t.Error("the account is not removed")
	}
	var n int
	a.st.db.QueryRow(`SELECT COUNT(*) FROM reputation`).Scan(&n)
	if n != 0 {
		t.Error("its answers stay behind")
	}
}

// ---------- replay ----------

func TestReplay(t *testing.T) {
	a := testApp(t)
	now := time.Now().UnixMilli()
	add := func(ago time.Duration, action, cc string) {
		_, err := a.st.db.Exec(`INSERT INTO fw(ts, action, iface, dir, proto, src, sport, dst, dport, rule, cc) VALUES(?,?,'WAN','in','tcp','198.51.100.1',1,'203.0.113.7',22,'r',?)`, now-ago.Milliseconds(), action, cc)
		must(t, err)
	}
	add(23*time.Hour, "block", "DE")
	add(time.Hour, "block", "FR")
	add(time.Hour, "block", "FR")
	add(time.Hour, "pass", "NL")
	add(time.Hour, "block", "LAN")
	add(26*time.Hour, "block", "US")
	w := httptest.NewRecorder()
	a.handleReplay(w, httptest.NewRequest("GET", "/api/replay?range=24h", nil))
	var r struct {
		From, To, Step int64
		Blocks         []map[string]int64
	}
	must(t, json.Unmarshal(w.Body.Bytes(), &r))
	if n := len(r.Blocks); n > replaySteps+1 || int64(n) < (r.To-r.From)/r.Step {
		t.Errorf("%d steps of %d ms", n, r.Step)
	}
	sum := map[string]int64{}
	for i, b := range r.Blocks {
		for cc, n := range b {
			sum[cc] += n
			if at := r.From + int64(i)*r.Step; cc == "FR" && (at > now-3600_000 || at+r.Step <= now-3600_000) {
				t.Errorf("FR in the step at %d", at)
			}
		}
	}
	if fmt.Sprint(sum) != "map[DE:1 FR:2]" {
		t.Errorf("countries: %v", sum)
	}
}

// ---------- why is this blocked ----------

func rule(desc, action, ifs, dir, src, dst string, more ...string) map[string]any {
	r := map[string]any{"enabled": "1", "description": desc, "action": action, "interface": ifs, "direction": dir, "source_net": src, "destination_net": dst, "quick": "1", "ipprotocol": "inet", "protocol": "any"}
	for i := 0; i+1 < len(more); i += 2 {
		r[more[i]] = more[i+1]
	}
	return r
}

func TestWhy(t *testing.T) {
	f := newFakeSense()
	f.aliases = map[string]string{pauseAlias: "", lanNetsAlias: "", blocklistAlias: "", "geo_allowed": "BE", "ports_web": "80\n8000:8010", "crowdsec_blocklists": ""}
	deny := rule("Default deny / state violation rule", "block", "", "in", "", "")
	deny["quick"], deny["is_automatic"] = false, true
	out := rule("let out anything from firewall host itself", "pass", "", "out", "", "")
	out["quick"], out["is_automatic"] = false, true
	f.rules = []map[string]any{deny, out,
		rule(pauseRuleDesc, "block", "lan,opt2", "in", pauseAlias, lanNetsAlias, "destination_not", "1"),
		rule("switched off", "block", "lan", "in", "any", "any", "enabled", "0"),
		rule("my blocks", "reject", "wan", "in", blocklistAlias, "any"),
		rule("countries", "block", "wan", "in", "geo_allowed", "any", "source_not", "1"),
		rule("web server", "pass", "wan", "in", "any", "192.168.1.80", "destination_port", "ports_web", "protocol", "TCP"),
		rule("no smtp out", "block", "wan", "out", "any", "any", "destination_port", "25", "protocol", "TCP"),
		rule("evenings", "block", "opt2", "in", "any", "198.51.100.99", "sched", "night"),
		rule("no LAN", "block", "opt2", "in", "any", "lan"),
		rule("LAN out", "pass", "inside", "in", "any", "any"),
		rule("tunnel", "pass", "wireguard", "in", "any", "192.168.1.80", "destination_port", "443", "protocol", "TCP/UDP"),
	}
	f.dnat = []map[string]any{{"descr": "web", "interface": "wan", "protocol": "tcp", "destination.network": "wanip", "destination.port": "8080", "target": "192.168.1.80", "local-port": "80"}}
	f.refs = map[string][]string{"192.168.70.66": {pauseAlias}, "198.51.100.13": {blocklistAlias, "geo_allowed"}, "198.51.100.20": {"geo_allowed"}, "192.168.1.80": {lanNetsAlias}, "192.168.1.10": {lanNetsAlias}, "192.168.70.10": {lanNetsAlias}}
	a := featureApp(t, f)
	a.custom["192.168.70.10"] = "Camera"
	a.more.Paused["192.168.70.66"] = 0
	defer func(old func(context.Context, string) ([]net.IP, error)) { whyLookup = old }(whyLookup)
	whyLookup = func(_ context.Context, h string) ([]net.IP, error) {
		if h == "two.example.com" {
			return []net.IP{net.ParseIP("198.51.100.98"), net.ParseIP("192.168.1.80")}, nil
		}
		return nil, &net.DNSError{IsNotFound: true}
	}
	for _, c := range []struct {
		src, dst, proto string
		port            int
		verdict, title  string
	}{
		{"camera", "198.51.100.5", "tcp", 443, "allowed", ""},
		{"Camera", "192.168.1.10", "tcp", 443, "blocked", "no LAN"},
		{"192.168.70.10", "192.168.70.11", "tcp", 80, "direct", "IOT"},
		{"192.168.70.66", "198.51.100.5", "tcp", 443, "blocked", "paused"},
		{"192.168.70.10", "198.51.100.5", "tcp", 25, "blocked", "no smtp out"},
		{"192.168.70.10", "198.51.100.99", "tcp", 443, "unsure", ""},
		{"198.51.100.13", "203.0.113.7", "tcp", 8080, "blocked", "You blocked"},
		{"198.51.100.14", "203.0.113.7", "tcp", 8080, "blocked", "allowed countries"},
		{"198.51.100.20", "203.0.113.7", "tcp", 8080, "allowed", ""},
		{"198.51.100.20", "192.168.1.80", "tcp", 80, "allowed", ""},
		{"198.51.100.20", "192.168.1.80", "tcp", 22, "blocked", "No port forward"},
		{"203.0.113.50", "192.168.1.80", "tcp", 22, "blocked", "No port forward"}, // a neighbour on the WAN side
		{"198.51.100.20", "203.0.113.7", "udp", 53, "blocked", "No rule allows"},
		{"198.51.100.20", "203.0.113.7", "icmp", 0, "blocked", "No rule allows"},
		{"10.9.0.5", "192.168.1.80", "udp", 443, "allowed", ""},
		{"10.9.0.5", "192.168.1.80", "udp", 444, "blocked", "No rule allows"},
		{"Camera", "two.example.com", "tcp", 443, "partly", "no LAN"},
		{"Camera", "gone.example.com", "tcp", 443, "unsure", "no address"},
	} {
		y, err := a.why(context.Background(), c.src, c.dst, c.proto, c.port)
		if err != nil {
			t.Errorf("%s → %s: %v", c.src, c.dst, err)
			continue
		}
		if y.Verdict != c.verdict || !strings.Contains(y.Title, c.title) {
			t.Errorf("%s → %s %s %d: %s %q, want %s %q\n%+v", c.src, c.dst, c.proto, c.port, y.Verdict, y.Title, c.verdict, c.title, y.Steps)
		}
	}
	for _, c := range [][2]string{{"example.com", "Camera"}, {"Camera", "2001:db8::1"}, {"Camera", "what is this"}} {
		if _, err := a.why(context.Background(), c[0], c[1], "tcp", 443); err == nil {
			t.Errorf("%v is accepted", c)
		}
	}
	for _, c := range f.calls {
		if strings.HasPrefix(c, "POST") && !strings.HasSuffix(c, "/find_references") {
			t.Errorf("it changed something: %s", c)
		}
	}
}

func TestWhyDNS(t *testing.T) {
	f := newFakeSense()
	f.rules = []map[string]any{rule("LAN out", "pass", "", "", "any", "any")}
	a := featureApp(t, f)
	on := true
	ag := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/control/status" {
			fmt.Fprintf(w, `{"protection_enabled":%v}`, on)
		} else if r.URL.Query().Get("client") != "192.168.1.10" {
			w.WriteHeader(400)
		} else {
			fmt.Fprint(w, `{"reason":"FilteredBlackList","rules":[{"text":"||ads.example.com^"}],"ip_addrs":null}`)
		}
	}))
	defer ag.Close()
	a.ags = adguardServers(envOf(map[string]string{"ADGUARD_URL": ag.URL}), false)
	defer func(old func(context.Context, string) ([]net.IP, error)) { whyLookup = old }(whyLookup)
	whyLookup = func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("198.51.100.5")}, nil }
	ask := func() *Why {
		y, err := a.why(context.Background(), "192.168.1.10", "https://ads.example.com/x", "tcp", 443)
		must(t, err)
		return y
	}
	if y := ask(); y.Verdict != "blocked" || !strings.Contains(y.Title, "DNS filter") || !strings.Contains(y.Steps[0].Text, "||ads.example.com^") {
		t.Errorf("blocked by the DNS filter: %+v", y)
	}
	on = false
	if y := ask(); y.Verdict != "allowed" {
		t.Errorf("with protection off: %+v", y)
	}
}
