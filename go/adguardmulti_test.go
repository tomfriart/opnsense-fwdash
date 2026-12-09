package main

// Up to three AdGuard Home servers (ADGUARD_…, ADGUARD2_…, ADGUARD3_…), each
// optional: their query logs are read side by side.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func envOf(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestAdGuardServersFromEnv(t *testing.T) {
	if s := adguardServers(envOf(nil), false); len(s) != 0 {
		t.Fatalf("none set: %d servers", len(s))
	}
	// any one of the three on its own
	one := adguardServers(envOf(map[string]string{"ADGUARD2_URL": "http://192.168.1.250", "ADGUARD2_USER": "u2", "ADGUARD2_PASSWORD": "p2"}), false)
	if len(one) != 1 || one[0].link != "AdGuard" || one[0].cursor != "adguardCursor2" || one[0].c.key != "u2" || one[0].c.secret != "p2" {
		t.Fatalf("only the second: %+v", one)
	}
	all := adguardServers(envOf(map[string]string{
		"ADGUARD_URL": "192.168.1.1:3000", "ADGUARD_USER": "u1", "ADGUARD_PASSWORD": "p1",
		"ADGUARD2_URL": "http://192.168.1.250/", "ADGUARD3_URL": " http://10.0.0.53:8080 ",
	}), false)
	if len(all) != 3 {
		t.Fatalf("three: %d", len(all))
	}
	want := []struct{ base, link, cursor string }{
		{"https://192.168.1.1:3000", "AdGuard 192.168.1.1:3000", "adguardCursor"},
		{"http://192.168.1.250", "AdGuard 192.168.1.250", "adguardCursor2"},
		{"http://10.0.0.53:8080", "AdGuard 10.0.0.53:8080", "adguardCursor3"},
	}
	for i, w := range want {
		if s := all[i]; s.c.base != w.base || s.link != w.link || s.cursor != w.cursor {
			t.Errorf("server %d: %s %q %q, want %+v", i+1, s.c.base, s.link, s.cursor, w)
		}
	}
}

// fakeAdGuard serves a query log; every entry is a second older than the one before.
func fakeAdGuard(t *testing.T, entries ...string) *httptest.Server {
	now := time.Now()
	var b strings.Builder
	b.WriteString(`{"data":[`)
	for i, e := range entries {
		client, name, _ := strings.Cut(e, " ")
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"time":"` + now.Add(-time.Duration(i+1)*time.Second).Format(time.RFC3339Nano) + `","client":"` + client +
			`","reason":"NotFilteredNotFound","question":{"name":"` + name + `","type":"A"},"answer":[]}`)
	}
	b.WriteString(`]}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(b.String())) }))
	t.Cleanup(srv.Close)
	return srv
}

func TestQueriesFromSeveralAdGuards(t *testing.T) {
	a, st := newTestApp(t)
	fw := fakeAdGuard(t, "192.168.1.50 phone.example.com", "192.168.1.250 forwarded.example.com")
	nas := fakeAdGuard(t, "192.168.1.60 tv.example.com", "192.168.1.60 tv.example.com")
	a.ags = adguardServers(envOf(map[string]string{"ADGUARD_URL": fw.URL, "ADGUARD2_URL": nas.URL,
		"ADGUARD3_URL": "http://192.168.1.250"}), false) // a third, here only to be recognised
	for _, s := range a.ags[:2] {
		if err := a.pollAdGuard(context.Background(), s); err != nil {
			t.Fatal(err)
		}
		a.pollAdGuard(context.Background(), s) // nothing new: must not count twice
	}
	top := func(ip string) []DomainCount { return a.topDomains(context.Background(), ip)["top"].([]DomainCount) }
	if d := top("192.168.1.50"); len(d) != 1 || d[0].Domain != "phone.example.com" {
		t.Fatalf("from the first server: %+v", d)
	}
	if d := top("192.168.1.60"); len(d) != 1 || d[0].N != 2 {
		t.Fatalf("from the second server: %+v", d)
	}
	// the third server passed a query on to the first: the device that asked
	// was counted by the third, not the server as if it were a device
	if d := top("192.168.1.250"); len(d) != 0 {
		t.Fatalf("a server counted as a device: %+v", d)
	}
	if st.Setting("adguardCursor") == "" || st.Setting("adguardCursor2") == "" || st.Setting("adguardCursor") == st.Setting("adguardCursor2") {
		t.Fatalf("each server keeps its own place: %q %q", st.Setting("adguardCursor"), st.Setting("adguardCursor2"))
	}
}

func TestEachAdGuardIsItsOwnLink(t *testing.T) {
	a, st := newTestApp(t)
	a.opn = NewOPN("https://192.168.1.1:442", "k", "s", false)
	a.ags = adguardServers(envOf(map[string]string{"ADGUARD_URL": "https://192.168.1.1:3000", "ADGUARD2_URL": "http://192.168.1.250"}), false)
	boom := context.DeadlineExceeded
	a.linkResult("OPNsense", boom)
	for _, s := range a.ags {
		a.linkResult(s.link, boom)
	}
	a.checkLinks(time.Now().Add(6 * time.Minute))
	// the firewall's own AdGuard is part of the firewall's outage; the other is its own
	var titles []string
	rows, _ := st.db.Query(`SELECT title FROM notifications WHERE kind='conn_lost'`)
	for rows.Next() {
		var s string
		rows.Scan(&s)
		titles = append(titles, s)
	}
	rows.Close()
	if all := strings.Join(titles, "\n"); len(titles) != 2 || !strings.Contains(all, "OPNsense") || !strings.Contains(all, "AdGuard 192.168.1.250") {
		t.Fatalf("want OPNsense and AdGuard 192.168.1.250, got %q", titles)
	}
}
