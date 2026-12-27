package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const cfgV1 = `<?xml version="1.0"?>
<opnsense>
  <revision><time>1</time><description>x</description></revision>
  <system>
    <user uuid="u-1"><name>root</name><password>$2y$10$secrethash</password><disabled>0</disabled></user>
    <ssh><enabled>disabled</enabled></ssh>
  </system>
  <filter>
    <rule><descr>Allow LAN</descr><interface>lan</interface><disabled/></rule>
    <rule><descr>Block GeoIP</descr><interface>wan</interface></rule>
  </filter>
  <OPNsense>
    <IDS><general><mode>pcap</mode></general></IDS>
    <HAProxy><general><enabled>1</enabled></general></HAProxy>
  </OPNsense>
</opnsense>`

func cfgV2() string {
	s := strings.Replace(cfgV1, "<time>1</time>", "<time>2</time>", 1)
	s = strings.Replace(s, "$2y$10$secrethash", "$2y$10$otherhash", 1)
	s = strings.Replace(s, "<mode>pcap</mode>", "<mode>divert</mode>", 1)
	s = strings.Replace(s, "<descr>Allow LAN</descr><interface>lan</interface><disabled/>", "<descr>Allow LAN</descr><interface>lan</interface><disabled>1</disabled>", 1)
	s = strings.Replace(s, "</filter>", "<rule><descr>Port 22</descr><interface>wan</interface></rule></filter>", 1)
	s = strings.Replace(s, `<user uuid="u-1">`, `<user uuid="u-2"><name>bob</name><password>pw</password></user><user uuid="u-1">`, 1)
	s = strings.Replace(s, "<HAProxy><general><enabled>1</enabled>", "<HAProxy><general><enabled>0</enabled>", 1)
	return s
}

func TestRedactConfig(t *testing.T) {
	r := string(redactConfig([]byte(cfgV1), "salt"))
	if strings.Contains(r, "secrethash") {
		t.Fatal("password hash kept")
	}
	if !strings.Contains(r, "<password>"+hidden+" #") || !strings.Contains(r, "<descr>Allow LAN</descr>") {
		t.Fatalf("unexpected redaction:\n%s", r)
	}
	if string(redactConfig([]byte(cfgV1), "salt")) != r {
		t.Fatal("not stable")
	}
	if strings.Contains(string(redactConfig([]byte(cfgV2()), "salt")), r[strings.Index(r, hidden):strings.Index(r, hidden)+len(hidden)+8]) {
		t.Fatal("a changed password has the same fingerprint")
	}
}

func TestCompareConfigs(t *testing.T) {
	ch, err := compareConfigs(redactConfig([]byte(cfgV1), "s"), redactConfig([]byte(cfgV2()), "s"))
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, c := range ch {
		lines = append(lines, fmt.Sprintf("%v %s", c.Important, changeLine(c)))
	}
	got := strings.Join(lines, "\n")
	for _, want := range []string{
		"true ~ Intrusion detection: mode: pcap → divert",
		"true ~ Firewall rules: Allow LAN · disabled: (empty) → 1",
		"true + Firewall rules: Port 22 added",
		"true + Users: bob added",
		"true ~ Users: root · password (secret) changed",
		"false ~ HAProxy: general › enabled: 1 → 0",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "revision") || strings.Contains(got, "bob · ") || strings.Contains(got, "Port 22 ·") {
		t.Errorf("revision or fields of an added item listed:\n%s", got)
	}
	if len(ch) != 6 {
		t.Errorf("want 6 changes, got %d:\n%s", len(ch), got)
	}
	title, body := driftNote(ch, ConfigChange{User: "admin@192.168.1.10", Desc: "/firewall_rules.php made changes"})
	if title == "" || strings.Contains(body, "HAProxy") || !strings.HasPrefix(body, "admin: /firewall_rules.php") {
		t.Errorf("drift note %q:\n%s", title, body)
	}
}

func TestSnapshotDriftNotification(t *testing.T) {
	var mu sync.Mutex
	cfg, backups := cfgV1, []map[string]string{{"id": "config-1.xml", "time": fmt.Sprint(time.Now().Unix() - 600), "description": "a", "username": "root"}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/api/core/backup/backups/this":
			json.NewEncoder(w).Encode(map[string]any{"items": backups})
		case "/api/core/backup/download/this":
			w.Write([]byte(cfg))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	a, st := newTestApp(t)
	a.opn = NewOPN(srv.URL, "k", "s", false)
	a.dataDir = t.TempDir()
	ctx := context.Background()
	if err := a.pollConfig(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	st.db.QueryRow(`SELECT COUNT(*) FROM config_snaps`).Scan(&n)
	if n != 1 {
		t.Fatalf("want the first snapshot, have %d", n)
	}
	mu.Lock()
	cfg = cfgV2()
	backups = append([]map[string]string{{"id": "config-2.xml", "time": fmt.Sprint(time.Now().Unix() - 60), "description": "/system_advanced_admin.php made changes", "username": "admin@192.168.1.10"}}, backups...)
	mu.Unlock()
	if err := a.pollConfig(ctx); err != nil {
		t.Fatal(err)
	}
	got := notes(t, st, "config_drift")
	if len(got) != 1 || !strings.Contains(got[0], "Intrusion detection: mode: pcap → divert") {
		t.Fatalf("drift notification: %q", got)
	}
	if c := notes(t, st, "config_change"); len(c) != 0 {
		t.Fatalf("also a plain change notification: %q", c)
	}
	// the API lists both snapshots and compares them
	w := httptest.NewRecorder()
	a.handleSnapshots(w, httptest.NewRequest("GET", "/api/config/snapshots", nil))
	var snaps []struct{ TS int64 }
	json.Unmarshal(w.Body.Bytes(), &snaps)
	if len(snaps) != 2 {
		t.Fatalf("snapshots: %s", w.Body)
	}
	w = httptest.NewRecorder()
	a.handleCompare(w, httptest.NewRequest("GET", fmt.Sprintf("/api/config/compare?from=%d&to=%d", snaps[1].TS, snaps[0].TS), nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"total":6`) {
		t.Fatalf("compare: %d %s", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	a.handleCompare(w, httptest.NewRequest("GET", "/api/config/compare?from=../../etc&to=1", nil))
	if w.Code != 400 {
		t.Fatalf("bad input accepted: %d", w.Code)
	}
	// nothing changed: no new snapshot
	if err := a.pollConfig(ctx); err != nil {
		t.Fatal(err)
	}
	st.db.QueryRow(`SELECT COUNT(*) FROM config_snaps`).Scan(&n)
	if n != 2 {
		t.Fatalf("want 2 snapshots, have %d", n)
	}
}

func TestLinksAndDowntime(t *testing.T) {
	a, st := newTestApp(t)
	boom := fmt.Errorf("dial tcp: connection refused")
	a.linkResult("OPNsense", boom)
	a.linkResult(linkStream, boom)
	a.checkLinks(time.Now())
	if n := notes(t, st, "conn_lost"); len(n) != 0 {
		t.Fatalf("notified before the grace time: %q", n)
	}
	a.checkLinks(time.Now().Add(6 * time.Minute))
	n := notes(t, st, "conn_lost")
	if len(n) != 1 || !strings.Contains(n[0], "refuses connections") {
		t.Fatalf("want one notice for OPNsense only, got %q", n)
	}
	a.linkResult("OPNsense", nil)
	if n = notes(t, st, "conn_lost"); len(n) != 2 || !strings.Contains(n[1], "unreachable for") {
		t.Fatalf("no reconnect notice: %q", n)
	}
	title, body := downtimeNote(time.Now().Add(-40*time.Minute).UnixMilli(), time.Now().UnixMilli())
	if title == "" || !strings.Contains(body, "(40 min)") {
		t.Fatalf("downtime %q %q", title, body)
	}
	if title, _ := downtimeNote(time.Now().Add(-time.Minute).UnixMilli(), time.Now().UnixMilli()); title != "" {
		t.Fatal("a quick restart was reported")
	}
}
