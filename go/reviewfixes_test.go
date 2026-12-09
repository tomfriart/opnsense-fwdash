package main

// Regression tests for the problems found in the code review of the
// configuration history, the pinned alerts and the connection watch.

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

// fakeBackups serves a backup list and a configuration download that the test can change.
type fakeBackups struct {
	mu     sync.Mutex
	cfg    string
	list   []map[string]string
	failDL int // downloads that fail before one works
	srv    *httptest.Server
}

func newFakeBackups(t *testing.T, cfg string) *fakeBackups {
	f := &fakeBackups{cfg: cfg}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.URL.Path {
		case "/api/core/backup/backups/this":
			json.NewEncoder(w).Encode(map[string]any{"items": f.list})
		case "/api/core/backup/download/this":
			if f.failDL > 0 {
				f.failDL--
				http.Error(w, "busy", 500)
				return
			}
			w.Write([]byte(f.cfg))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// add puts a new backup at the top of the list, made secs seconds ago.
func (f *fakeBackups) add(secs int64, desc, cfg string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ts := time.Now().Unix() - secs
	f.list = append([]map[string]string{{"id": fmt.Sprintf("config-%d.xml", ts), "time": fmt.Sprint(ts), "description": desc, "username": "admin@192.168.1.10"}}, f.list...)
	if cfg != "" {
		f.cfg = cfg
	}
}

func configApp(t *testing.T, f *fakeBackups) (*App, *Store) {
	a, st := newTestApp(t)
	a.opn = NewOPN(f.srv.URL, "k", "s", false)
	a.dataDir = t.TempDir()
	return a, st
}

func TestRepeatedTagsAreCompared(t *testing.T) {
	v1 := `<opnsense><system><group><name>admins</name><member>0</member><member>2000</member><member>2001</member></group></system></opnsense>`
	v2 := strings.Replace(v1, "<member>2000</member>", "", 1)
	ch, err := compareConfigs([]byte(v1), []byte(v2))
	if err != nil {
		t.Fatal(err)
	}
	if len(ch) != 1 || !strings.Contains(changeLine(ch[0]), "0, 2000, 2001 → 0, 2001") {
		t.Fatalf("a member taken out of admins: %+v", ch)
	}
}

func TestDriftRuleOffStillSendsChange(t *testing.T) {
	f := newFakeBackups(t, cfgV1)
	f.add(600, "a", "")
	a, st := configApp(t, f)
	cfg := a.notif.Settings()
	cfg.Rules["config_drift"] = false
	a.notif.Save(cfg)
	ctx := context.Background()
	a.pollConfig(ctx)
	f.add(60, "/firewall_rules.php made changes", cfgV2())
	a.pollConfig(ctx)
	if n := notes(t, st, "config_change"); len(n) != 1 {
		t.Fatalf("with the drift alert off, the plain notice must still come: %q", n)
	}
}

func TestUserChangeRightAfterOwnWrite(t *testing.T) {
	f := newFakeBackups(t, cfgV1)
	f.add(600, "a", "")
	a, st := configApp(t, f)
	ctx := context.Background()
	a.pollConfig(ctx)
	// fwdash updates an alias; 30 s later someone changes the IDS mode
	notePost("/api/firewall/alias/set_item/u-pause")
	f.add(0, "/api/firewall/alias/set_item/u-pause made changes", "")
	f.add(0, "/api/ids/settings/set made changes", strings.Replace(cfgV1, "<mode>pcap</mode>", "<mode>divert</mode>", 1))
	a.pollConfig(ctx)
	if n := notes(t, st, "config_drift"); len(n) != 1 || !strings.Contains(n[0], "pcap → divert") {
		t.Fatalf("the user's change was taken for fwdash's own: %q", n)
	}
}

func TestOwnWriteAloneIsQuietAndRemembered(t *testing.T) {
	f := newFakeBackups(t, cfgV1)
	f.add(600, "a", "")
	a, st := configApp(t, f)
	ctx := context.Background()
	a.pollConfig(ctx)
	notePost("/api/firewall/alias/set_item/u-sched")
	f.add(0, "/api/firewall/alias/set_item/u-sched made changes", "")
	a.pollConfig(ctx)
	if n := notes(t, st, "config_change"); len(n) != 0 {
		t.Fatalf("own change notified: %q", n)
	}
	// after a restart the own write is forgotten: it must not turn into news
	ownMu.Lock()
	ownPosts = map[string]int64{}
	ownMu.Unlock()
	a.pollConfig(ctx)
	if n := notes(t, st, "config_change"); len(n) != 0 {
		t.Fatalf("own change notified after a restart: %q", n)
	}
}

func TestFailedDownloadKeepsDriftAlert(t *testing.T) {
	f := newFakeBackups(t, cfgV1)
	f.add(600, "a", "")
	a, st := configApp(t, f)
	ctx := context.Background()
	a.pollConfig(ctx)
	f.add(60, "/firewall_rules.php made changes", cfgV2())
	f.failDL = 1
	if err := a.pollConfig(ctx); err == nil {
		t.Fatal("a failed copy should be reported and retried")
	}
	if n := notes(t, st, "config_change"); len(n) != 0 {
		t.Fatalf("downgraded to a plain notice: %q", n)
	}
	a.pollConfig(ctx)
	if n := notes(t, st, "config_drift"); len(n) != 1 {
		t.Fatalf("no drift alert after the retry: %q", n)
	}
	// downloads that keep failing fall back to the plain notice
	f.add(0, "/system_advanced_admin.php made changes", cfgV1)
	f.failDL = 10
	for i := 0; i < 4; i++ {
		a.pollConfig(ctx)
	}
	if n := notes(t, st, "config_change"); len(n) != 1 {
		t.Fatalf("no fallback notice: %q", n)
	}
}

func TestSaltMustBeSaved(t *testing.T) {
	a, st := newTestApp(t)
	st.db.Close()
	if _, err := a.snapSalt(); err == nil {
		t.Fatal("a salt that could not be saved was used")
	}
}

func TestRedactCDATA(t *testing.T) {
	r := string(redactConfig([]byte(`<opnsense><password><![CDATA[s3cr3t<x]]></password></opnsense>`), "salt"))
	if strings.Contains(r, "s3cr3t") || !strings.Contains(r, hidden) {
		t.Fatalf("CDATA secret kept: %s", r)
	}
}

func TestMutedHighAlertsDoNotPushOutOthers(t *testing.T) {
	a, st := newTestApp(t)
	now := time.Now().UnixMilli()
	tx, _ := st.db.Begin()
	for i := 0; i < 250; i++ {
		tx.Exec(`INSERT INTO alerts(ts,k,sid,sig,sev,class,proto,src,sport,dst,dport,cc,action,iface) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			now-int64(i)*60000, fmt.Sprint("noise", i), 9001, "noisy", "High", "", "TCP", "203.0.113.9", 1, "10.0.0.2", 80, "NL", "allowed", "wan")
	}
	tx.Exec(`INSERT INTO alerts(ts,k,sid,sig,sev,class,proto,src,sport,dst,dport,cc,action,iface) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		now-8*3600000, "real", 9002, "real one", "High", "", "TCP", "203.0.113.7", 1, "10.0.0.2", 80, "NL", "allowed", "wan")
	tx.Commit()
	a.SetMuted(9001, "noisy", true)
	got := a.highAlerts(httptest.NewRequest("GET", "/api/alerts/high", nil))
	if len(got) != 1 || got[0].SID != 9002 {
		t.Fatalf("want only the real alert, got %d", len(got))
	}
}

func TestNoStreamAlarmAfterFirewallReturns(t *testing.T) {
	a, st := newTestApp(t)
	boom := fmt.Errorf("dial tcp: i/o timeout")
	a.linkResult("OPNsense", boom)
	a.linkResult(linkStream, boom)
	// the firewall reboots for 8 minutes
	a.linkMu.Lock()
	for _, l := range a.links {
		l.failSince -= 8 * 60 * 1000
	}
	a.linkMu.Unlock()
	a.checkLinks(time.Now())
	a.linkResult("OPNsense", nil)
	a.checkLinks(time.Now().Add(10 * time.Second)) // the stream is still reconnecting
	n := notes(t, st, "conn_lost")
	if len(n) != 2 || strings.Contains(strings.Join(n, "\n"), "firewall log") {
		t.Fatalf("want lost + reconnected for OPNsense only, got %q", n)
	}
}

func TestAdGuardOnFirewallIsOneOutage(t *testing.T) {
	a, st := newTestApp(t)
	a.opn = NewOPN("https://192.168.1.1:442", "k", "s", false)
	a.ags = adguardServers(envOf(map[string]string{"ADGUARD_URL": "https://192.168.1.1:3000"}), false)
	boom := fmt.Errorf("no route to host")
	a.linkResult("OPNsense", boom)
	a.linkResult("AdGuard", boom)
	a.checkLinks(time.Now().Add(6 * time.Minute))
	if n := notes(t, st, "conn_lost"); len(n) != 1 {
		t.Fatalf("one outage of the firewall, want one notice: %q", n)
	}
	// AdGuard elsewhere is its own link
	b, st2 := newTestApp(t)
	b.opn = NewOPN("https://192.168.1.1:442", "k", "s", false)
	b.ags = adguardServers(envOf(map[string]string{"ADGUARD_URL": "http://192.168.1.5:3000"}), false)
	b.linkResult("OPNsense", boom)
	b.linkResult("AdGuard", boom)
	b.checkLinks(time.Now().Add(6 * time.Minute))
	if n := notes(t, st2, "conn_lost"); len(n) != 2 {
		t.Fatalf("want two notices, got %q", n)
	}
}
