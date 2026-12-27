package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDNSBypassAndNewBehaviour(t *testing.T) {
	states := `{"rows":[
	 {"proto":"udp","direction":"in","src_addr":"192.168.1.50","src_port":"5000","dst_addr":"8.8.8.8","dst_port":"53","nat_addr":null},
	 {"proto":"tcp","direction":"in","src_addr":"192.168.1.50","src_port":"5001","dst_addr":"1.1.1.1","dst_port":"443","nat_addr":null},
	 {"proto":"tcp","direction":"in","src_addr":"192.168.1.50","src_port":"5002","dst_addr":"94.140.14.14","dst_port":"853","nat_addr":null},
	 {"proto":"tcp","direction":"in","src_addr":"192.168.1.50","src_port":"5003","dst_addr":"203.0.113.5","dst_port":"443","nat_addr":null},
	 {"proto":"udp","direction":"in","src_addr":"192.168.1.60","src_port":"5004","dst_addr":"8.8.4.4","dst_port":"53","nat_addr":"192.168.1.1"},
	 {"proto":"tcp","direction":"out","src_addr":"198.51.100.1","src_port":"6000","dst_addr":"9.9.9.9","dst_port":"853","nat_addr":null},
	 {"proto":"udp","direction":"in","src_addr":"192.168.1.1","src_port":"7000","dst_addr":"9.9.9.9","dst_port":"53","nat_addr":null}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/diagnostics/firewall/query_states" {
			w.Write([]byte(states))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	a, st := newTestApp(t)
	a.opn = NewOPN(srv.URL, "k", "s", false)
	a.fwIPs = map[string]bool{"192.168.1.1": true}
	a.leases = []Lease{{IP: "192.168.1.50", Iface: "IOT"}}
	a.loadBehaviour()
	if err := a.pollStates(context.Background()); err != nil {
		t.Fatal(err)
	}
	list := a.dnsBypassList("")
	if len(list) != 4 {
		t.Fatalf("want 4 bypass entries (3 for .50, 1 redirected for .60), got %+v", list)
	}
	got := notes(t, st, "dns_bypass")
	if len(got) != 3 {
		t.Fatalf("want 3 notifications (the redirected one stays quiet), got %q", got)
	}
	joined := strings.Join(got, "\n")
	for _, want := range []string{"8.8.8.8 (Google) for DNS on port 53", "1.1.1.1 (Cloudflare) for DNS on port 443 (DNS over HTTPS)", "port 853 (DNS over TLS)"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %q", want, joined)
		}
	}
	for _, d := range a.dnsBypassList("192.168.1.60") {
		if !d.Redirected {
			t.Errorf("the redirected query is not marked: %+v", d)
		}
	}
	// still learning: nothing about new behaviour yet
	if n := notes(t, st, "new_behaviour"); len(n) != 0 {
		t.Fatalf("new behaviour reported while learning: %q", n)
	}
	// after the learning period, a new service port is news, once
	old := time.Now().Add(-4 * 24 * time.Hour).UnixMilli()
	a.beh.seen["192.168.1.50"]["start:"] = old
	st.db.Exec(`UPDATE dev_seen SET first=? WHERE ip=?`, old, "192.168.1.50") // all of it was seen while learning
	states = strings.Replace(states, `"dst_addr":"203.0.113.5","dst_port":"443"`, `"dst_addr":"203.0.113.5","dst_port":"22"`, 1)
	a.pollStates(context.Background())
	a.pollStates(context.Background())
	nb := notes(t, st, "new_behaviour")
	if len(nb) != 1 || !strings.Contains(nb[0], "Service: TCP 22 (SSH) to 203.0.113.5") {
		t.Fatalf("want one new-behaviour notification about SSH, got %q", nb)
	}
	if l := a.newBehaviourList("192.168.1.50"); len(l) != 1 || l[0]["label"] != "TCP 22 (SSH)" {
		t.Fatalf("device list: %v", l)
	}
	// a second poll does not repeat the DNS notifications
	if got := notes(t, st, "dns_bypass"); len(got) != 3 {
		t.Fatalf("dns bypass repeated: %d", len(got))
	}
}

func TestLoginHabits(t *testing.T) {
	k := loginHabits{}
	day := time.Date(2026, 12, 7, 14, 0, 0, 0, time.Local).UnixMilli()
	k.add(Login{TS: day, User: "sam", Service: "WebGui", From: "192.168.1.1", OK: true})
	if why := k.unusual(Login{TS: day, User: "sam", Service: "WebGui", From: "192.168.1.1"}); why != "" {
		t.Fatalf("usual login flagged: %s", why)
	}
	night := time.Date(2026, 12, 7, 3, 12, 0, 0, time.Local).UnixMilli()
	for l, want := range map[Login]string{
		{TS: day, User: "eve", Service: "WebGui", From: "192.168.1.1"}:   "first login by this user",
		{TS: day, User: "sam", Service: "sshd", From: "192.168.1.1"}:     "first login by sam to sshd",
		{TS: day, User: "sam", Service: "WebGui", From: "10.0.0.9"}:      "first login by sam from 10.0.0.9",
		{TS: night, User: "sam", Service: "WebGui", From: "192.168.1.1"}: "at night (03:12)",
	} {
		if why := k.unusual(l); !strings.Contains(why, want) {
			t.Errorf("%+v: got %q, want %q", l, why, want)
		}
	}
}

func TestAdGuardDomains(t *testing.T) {
	now := time.Now()
	ts := func(d time.Duration) string { return now.Add(-d).Format(time.RFC3339Nano) }
	log := `{"data":[
	 {"time":"` + ts(5*time.Second) + `","client":"192.168.1.50","reason":"NotFilteredNotFound","question":{"name":"api.example.com","type":"A"},"answer":[{"type":"A","value":"203.0.113.7"}]},
	 {"time":"` + ts(6*time.Second) + `","client":"192.168.1.50","reason":"FilteredBlackList","question":{"name":"ads.example.net","type":"A"},"answer":[]},
	 {"time":"` + ts(7*time.Second) + `","client":"192.168.1.50","reason":"NotFilteredNotFound","question":{"name":"api.example.com","type":"AAAA"},"answer":[{"type":"AAAA","value":"2001:db8::7"}]},
	 {"time":"` + ts(2*time.Hour) + `","client":"192.168.1.50","reason":"NotFilteredNotFound","question":{"name":"old.example.org","type":"A"},"answer":[]}]}`
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		w.Write([]byte(log))
	}))
	defer srv.Close()
	a, st := newTestApp(t)
	a.ags = adguardServers(envOf(map[string]string{"ADGUARD_URL": srv.URL, "ADGUARD_USER": "admin", "ADGUARD_PASSWORD": "pw"}), false)
	st.SetSetting("adguardCursor", ts(time.Hour)) // the 2-hour-old entry was counted before
	// the device has history from an earlier day
	st.db.Exec(`INSERT INTO dns_seen VALUES(?,?,?,?)`, "192.168.1.50", "known.example", now.AddDate(0, 0, -3).UnixMilli(), now.UnixMilli())
	if err := a.pollAdGuard(context.Background(), a.ags[0]); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(auth, "Basic ") {
		t.Fatalf("no basic auth sent: %q", auth)
	}
	a.pollAdGuard(context.Background(), a.ags[0]) // nothing new: must not count twice
	d := a.topDomains(context.Background(), "192.168.1.50")
	top := d["top"].([]DomainCount)
	if len(top) != 2 || top[0].Domain != "api.example.com" || top[0].N != 2 || top[1].Blocked != 1 {
		t.Fatalf("top domains: %+v", top)
	}
	fresh := d["newToday"].([]DomainCount)
	if len(fresh) != 2 {
		t.Fatalf("new today: %+v", fresh)
	}
	if got := a.domains.lookup("192.168.1.50", "203.0.113.7"); got != "api.example.com" {
		t.Fatalf("answer address not mapped to its domain: %q", got)
	}
}

func TestThreatText(t *testing.T) {
	a, st := newTestApp(t)
	_, wg, _ := net.ParseCIDR("10.99.0.1/30")
	_, lan, _ := net.ParseCIDR("192.168.1.1/24")
	a.ifnets = []ifNet{{name: "VPSTunnel", device: "wg3", net: wg}, {name: "LAN", device: "em0", net: lan}}
	a.names = map[string]string{"192.168.1.248": "nas1"}
	now := time.Now().UnixMilli()
	for i := 0; i < 3; i++ {
		st.AddAlert(Alert{TS: now - int64(i), Key: fmt.Sprint("k", i), SID: 2000001, Sig: "ET INFO Request to Hidden Environment File - Inbound", Sev: "Low", Src: "10.99.0.2", Dst: "192.168.1.248"})
	}
	al := Alert{TS: now, Key: "x", SID: 2056027, Sig: "ET WEB_SPECIFIC_APPS Wordpress LiteSpeed Cache Plugin debug.log Access Attempt (CVE-2024-44000)",
		Sev: "High", Class: "credential-theft", Proto: "TCP", Src: "10.99.0.2", Sport: 45690, Dst: "192.168.1.248", Dport: 8698, CC: "LAN", Action: "allowed", Iface: "LAN"}
	st.AddAlert(al)
	title, body := a.describeThreat(al)
	for _, want := range []string{
		"From 10.99.0.2 via VPSTunnel (wg3), real sender hidden",
		"4 alerts from this source in the last hour",
		"https://www.cve.org/CVERecord?id=CVE-2024-44000",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in:\n%s", want, body)
		}
	}
	if title != "Threat → nas1 TCP 8698 · not blocked" {
		t.Errorf("title %q", title)
	}
	t.Logf("%s\n%s", title, body)
}

func TestTeamsDelivery(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("content type %q", r.Header.Get("Content-Type"))
		}
		json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusAccepted) // what a Workflows webhook answers
	}))
	defer srv.Close()
	n := &Notifier{}
	if s := n.deliver(NotifySettings{TeamsURL: srv.URL}, "WAN problem", "wan1 is down\n\nsince 10:00", true); s != "Teams" {
		t.Fatalf("sent = %q", s)
	}
	att := got["attachments"].([]any)[0].(map[string]any)
	card := att["content"].(map[string]any)
	body := card["body"].([]any)
	if got["type"] != "message" || att["contentType"] != "application/vnd.microsoft.card.adaptive" || card["type"] != "AdaptiveCard" || len(body) != 3 {
		t.Fatalf("payload: %v", got)
	}
	head, last := body[0].(map[string]any), body[2].(map[string]any)
	if head["text"] != "WAN problem" || head["color"] != "Attention" || last["text"] != "since 10:00" || last["spacing"] != "Medium" {
		t.Fatalf("card body: %v", body)
	}

	// a refused webhook or no webhook at all is "not sent"
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) }))
	defer bad.Close()
	if s := n.deliver(NotifySettings{TeamsURL: bad.URL}, "t", "b", false); s != "not sent" {
		t.Fatalf("refused webhook: %q", s)
	}
	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "Webhook message delivery failed with error: Microsoft Teams endpoint returned HTTP error 413")
	}))
	defer old.Close()
	if s := n.deliver(NotifySettings{TeamsURL: old.URL}, "t", "b", false); s != "not sent" {
		t.Fatalf("connector error in a 200 answer: %q", s)
	}
	if s := n.deliver(NotifySettings{}, "t", "b", false); s != "not sent" {
		t.Fatalf("no webhook: %q", s)
	}

	st, err := OpenStore(filepath.Join(t.TempDir(), "t.db"), 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeStore(t, st) })
	nn := NewNotifier(st, NewHub())
	if err := nn.Save(NotifySettings{TeamsURL: "http://example.test/hook", QuietOff: true}); err == nil {
		t.Fatal("plain http webhook accepted")
	}
	if err := nn.Save(NotifySettings{TeamsURL: " https://example.test/hook ", QuietOff: true}); err != nil || nn.Settings().TeamsURL != "https://example.test/hook" {
		t.Fatalf("https webhook: %v %q", err, nn.Settings().TeamsURL)
	}
}

func TestRollupAndLongHistory(t *testing.T) {
	a := testApp(t)
	db := a.st.db
	now := time.Now()
	h := now.Add(-3 * time.Hour).UnixMilli()
	ins := func(ts int64, action, src, dst string, dport int, cc string) {
		if _, err := db.Exec(`INSERT INTO fw VALUES(?,?,?,?,?,?,?,?,?,?,?)`, ts, action, "WAN", "in", "TCP", src, 1000, dst, dport, "geo-block", cc); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 5; i++ {
		ins(h+int64(i), "block", "198.51.100.7", "192.168.1.1", 22, "NL")
	}
	ins(h, "block", "203.0.113.9", "192.168.1.1", 3389, "US")
	ins(h, "pass", "192.168.1.5", "203.0.113.20", 443, "US")
	db.Exec(`INSERT INTO traffic VALUES(?,?,?,?)`, h, "WAN", 1000, 500)
	db.Exec(`INSERT INTO traffic VALUES(?,?,?,?)`, h+2000, "WAN", 3000, 700)
	db.Exec(`INSERT INTO alerts(ts,k,sid,sig,sev) VALUES(?,?,?,?,?)`, h, "x", 1, "sig", "High")

	a.st.rollup(now)
	a.st.rollup(now.Add(time.Minute)) // again: totals must not double
	var blocks, in int64
	db.QueryRow(`SELECT SUM(n) FROM fw_h WHERE action='block'`).Scan(&blocks)
	db.QueryRow(`SELECT SUM(bin) FROM traffic_h`).Scan(&in)
	if blocks != 6 || in != 4000 {
		t.Fatalf("hourly: blocks %d, bytes in %d", blocks, in)
	}
	var top string
	var n int64
	db.QueryRow(`SELECT remote, n FROM fw_src_d ORDER BY n DESC LIMIT 1`).Scan(&top, &n)
	if top != "198.51.100.7" || n != 5 {
		t.Fatalf("daily sources: %s %d", top, n)
	}

	rec := httptest.NewRecorder()
	a.handleHistory(rec, httptest.NewRequest("GET", "/api/history?range=30d", nil))
	var out struct {
		Kpi        map[string]int64 `json:"kpi"`
		TopSources []TopItem        `json:"topSources"`
		TopPorts   []TopItem        `json:"topPorts"`
		Geo        []CountryStat    `json:"geo"`
		LongFrom   int64            `json:"longFrom"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Kpi["blocks"] != 6 || out.Kpi["passes"] != 1 || out.Kpi["high"] != 1 || out.LongFrom == 0 {
		t.Fatalf("kpi %v longFrom %d", out.Kpi, out.LongFrom)
	}
	if len(out.TopSources) == 0 || out.TopSources[0].Label != "198.51.100.7" || out.TopSources[0].N != 5 {
		t.Fatalf("top sources %+v", out.TopSources)
	}
	if len(out.TopPorts) == 0 || out.TopPorts[0].Label != "22" {
		t.Fatalf("top ports %+v", out.TopPorts)
	}
	found := false
	for _, g := range out.Geo {
		found = found || (g.CC == "NL" && g.Blocks == 5)
	}
	if !found {
		t.Fatalf("countries %+v", out.Geo)
	}
}

func TestDescribeThreat(t *testing.T) {
	a := testApp(t)
	a.custom["192.168.1.30"] = "nas1"
	a.more.Exposure = []Exposed{{Kind: "forward", Enabled: true, Desc: "Web server", Iface: "WAN", Proto: "TCP", Port: "443", Target: "192.168.1.30", TPort: "8443"}}
	now := time.Now().UnixMilli()
	al := Alert{TS: now, SID: 2056027, Sig: "ET WEB probe (CVE-2024-44000)", Sev: "High", Class: "web-application-attack", Proto: "TCP",
		Src: "203.0.113.9", Sport: 40000, Dst: "192.168.1.30", Dport: 8443, CC: "NL", Action: "allowed", Iface: "WAN"}
	for i := 0; i < 2; i++ {
		al.Key = "k" + string(rune('a'+i))
		a.st.AddAlert(al)
	}
	title, body := a.describeThreat(al)
	if title != "Threat → nas1 TCP 8443 (HTTPS alt) · not blocked" {
		t.Errorf("title: %q", title)
	}
	for _, want := range []string{
		"ET WEB probe (CVE-2024-44000)",
		"From 203.0.113.9",
		"To nas1 (192.168.1.30) · TCP 8443 (HTTPS alt)",
		"Port forward Web server · WAN TCP 443 → 192.168.1.30:8443",
		"2 alerts from this source in the last hour",
		"https://www.cve.org/CVERecord?id=CVE-2024-44000",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q:\n%s", want, body)
		}
	}
	al.Action = "blocked"
	if title, _ := a.describeThreat(al); !strings.HasSuffix(title, "· blocked") {
		t.Errorf("blocked title: %q", title)
	}
}

func TestThreatHelpers(t *testing.T) {
	for act, want := range map[string]bool{"blocked": true, "drop": true, "dropped": true, "Blocked": true, "allowed": false, "": false} {
		if threatBlocked(act) != want {
			t.Errorf("threatBlocked(%q) != %v", act, want)
		}
	}
	for spec, want := range map[string]bool{"": true, "8443": true, "8000-9000": true, "8000:9000": true, "80": false, "9000-9100": false, "x": false} {
		if portIn(spec, 8443) != want {
			t.Errorf("portIn(%q, 8443) != %v", spec, want)
		}
	}
}
