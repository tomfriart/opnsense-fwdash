package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func notes(t *testing.T, st *Store, kind string) []string {
	rows, err := st.db.Query(`SELECT body FROM notifications WHERE kind=? ORDER BY ts`, kind)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var b string
		rows.Scan(&b)
		out = append(out, b)
	}
	return out
}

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
	k.add(Login{TS: day, User: "tom", Service: "WebGui", From: "192.168.1.1", OK: true})
	if why := k.unusual(Login{TS: day, User: "tom", Service: "WebGui", From: "192.168.1.1"}); why != "" {
		t.Fatalf("usual login flagged: %s", why)
	}
	night := time.Date(2026, 12, 7, 3, 12, 0, 0, time.Local).UnixMilli()
	for l, want := range map[Login]string{
		{TS: day, User: "eve", Service: "WebGui", From: "192.168.1.1"}:   "first login by this user",
		{TS: day, User: "tom", Service: "sshd", From: "192.168.1.1"}:     "first login by tom to sshd",
		{TS: day, User: "tom", Service: "WebGui", From: "10.0.0.9"}:      "first login by tom from 10.0.0.9",
		{TS: night, User: "tom", Service: "WebGui", From: "192.168.1.1"}: "at night (03:12)",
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
	a.ag = NewOPN(srv.URL, "admin", "pw", false)
	st.SetSetting("adguardCursor", ts(time.Hour)) // the 2-hour-old entry was counted before
	// the device has history from an earlier day
	st.db.Exec(`INSERT INTO dns_seen VALUES(?,?,?,?)`, "192.168.1.50", "known.example", now.AddDate(0, 0, -3).UnixMilli(), now.UnixMilli())
	if err := a.pollAdGuard(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(auth, "Basic ") {
		t.Fatalf("no basic auth sent: %q", auth)
	}
	a.pollAdGuard(context.Background()) // nothing new: must not count twice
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
		"Action: NOT blocked",
		"From: 10.99.0.2 on VPSTunnel (WireGuard tunnel wg3)",
		"the real sender is on the other side",
		"To: nas1 (192.168.1.248) on LAN, TCP 8698",
		"Type: credential-theft · signature 2056027",
		"3× ET INFO Request to Hidden Environment File - Inbound",
		"https://www.cve.org/CVERecord?id=CVE-2024-44000",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in:\n%s", want, body)
		}
	}
	if title != "High-severity threat → nas1, TCP 8698" {
		t.Errorf("title %q", title)
	}
	t.Logf("%s\n%s", title, body)
}
