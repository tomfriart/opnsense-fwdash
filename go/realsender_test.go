package main

// The real sender behind our own proxy (X-Forwarded-For in Suricata's alert)
// in the threat notification.

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRealSender(t *testing.T) {
	for _, c := range []struct{ src, dir, xff, want string }{
		{"10.99.0.2", "to_server", "203.0.113.9", "203.0.113.9"},
		{"10.99.0.2", "to_server", " 198.51.100.4 , 203.0.113.9", "203.0.113.9"}, // the proxy appends: rightmost
		{"10.99.0.2", "to_server", "203.0.113.9, 10.0.0.5", "203.0.113.9"},       // an inner hop of ours is skipped
		{"10.99.0.2", "to_server", "203.0.113.9:51234", "203.0.113.9"},
		{"10.99.0.2", "to_server", "[2001:db8::7]:443", "2001:db8::7"},
		{"10.99.0.2", "", "203.0.113.9", "203.0.113.9"},
		{"10.99.0.2", "to_client", "203.0.113.9", ""},    // a reply: the source is our server
		{"198.51.100.1", "to_server", "203.0.113.9", ""}, // from the internet the header is the sender's own words
		{"10.99.0.2", "to_server", "unknown", ""},
		{"10.99.0.2", "to_server", "10.0.0.5", ""},
		{"10.99.0.2", "to_server", "", ""},
	} {
		if got := realSender(c.src, c.dir, c.xff); got != c.want {
			t.Errorf("realSender(%q, %q, %q) = %q, want %q", c.src, c.dir, c.xff, got, c.want)
		}
	}
}

func TestParseAlertsReadsForwardedFor(t *testing.T) {
	raw := []byte(`{"rows":[
	 {"timestamp":"2026-12-08T18:00:00.000000+0100","flow_id":1,"in_iface":"wg3","src_ip":"10.99.0.2","src_port":40000,"dest_ip":"192.168.1.53","dest_port":8123,"proto":"TCP","alert":"ET X","alert_sid":1,"alert_action":"allowed","direction":"to_server","http":{"hostname":"home.example.com","url":"/.env","xff":"203.0.113.9"}},
	 {"timestamp":"2026-12-08T18:00:01.000000+0100","flow_id":2,"in_iface":"wg3","src_ip":"10.99.0.2","src_port":40001,"dest_ip":"192.168.1.248","dest_port":514,"proto":"UDP","alert":"ET Y","alert_sid":2,"alert_action":"allowed","direction":"to_server"}]}`)
	al, err := ParseAlerts(raw, nil)
	if err != nil || len(al) != 2 {
		t.Fatal(err, len(al))
	}
	if al[0].Real != "203.0.113.9" || al[1].Real != "" {
		t.Fatalf("real senders %q %q", al[0].Real, al[1].Real)
	}
}

func TestThreatTextNamesRealSender(t *testing.T) {
	a, st := newTestApp(t)
	_, wg, _ := net.ParseCIDR("10.99.0.1/30")
	_, lan, _ := net.ParseCIDR("192.168.1.1/24")
	a.ifnets = []ifNet{{name: "VPSTunnel", device: "wg3", net: wg}, {name: "LAN", device: "em0", net: lan}}
	now := time.Now().UnixMilli()
	// the tunnel carries two scanners; only one of them is this sender
	for i, real := range []string{"203.0.113.9", "203.0.113.9", "198.51.100.4", ""} {
		st.AddAlert(Alert{TS: now - int64(i+1), Key: fmt.Sprint("k", i), SID: 1, Sig: "ET INFO probe", Sev: "Low", Src: "10.99.0.2", Dst: "192.168.1.53", Real: real})
	}
	al := Alert{TS: now, Key: "x", SID: 2056027, Sig: "ET WEB_SPECIFIC_APPS probe (CVE-2024-44000)", Sev: "High", Proto: "TCP",
		Src: "10.99.0.2", Sport: 45690, Dst: "192.168.1.53", Dport: 8123, Action: "allowed", Real: "203.0.113.9"}
	st.AddAlert(al)
	_, body := a.describeThreat(al)
	for _, want := range []string{"From 203.0.113.9 via VPSTunnel (wg3)\n", "3 alerts from this sender in the last hour"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in:\n%s", want, body)
		}
	}
	if strings.Contains(body, "hidden") {
		t.Errorf("still says hidden:\n%s", body)
	}
	// stored and read back, so the test notification shows it too
	got := a.queryAlerts(context.Background(), `WHERE k=?`, "x")
	if len(got) != 1 || got[0].Real != "203.0.113.9" {
		t.Fatalf("read back %+v", got)
	}
	// a proxy on the LAN instead of a tunnel
	al.Src, al.Key = "192.168.1.248", "y"
	if _, body = a.describeThreat(al); !strings.Contains(body, "From 203.0.113.9, forwarded by 192.168.1.248 on LAN") {
		t.Errorf("LAN proxy:\n%s", body)
	}
}

func TestOldDatabaseGetsRealSenderColumn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE alerts(ts INTEGER, k TEXT UNIQUE, sid INTEGER, sig TEXT, sev TEXT, class TEXT, proto TEXT, src TEXT, sport INTEGER, dst TEXT, dport INTEGER, cc TEXT, action TEXT, iface TEXT);
		INSERT INTO alerts VALUES(1,'old',1,'s','Low','','TCP','10.99.0.2',1,'192.168.1.53',80,'LAN','allowed','wg3')`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	for i := 0; i < 2; i++ { // twice: the second open finds the column already there
		st, err := OpenStore(path, 7*24*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		st.AddAlert(Alert{TS: 2, Key: fmt.Sprint("new", i), Src: "10.99.0.2", Real: "203.0.113.9"})
		var old, n string
		st.db.QueryRow(`SELECT real_src FROM alerts WHERE k='old'`).Scan(&old)
		st.db.QueryRow(`SELECT real_src FROM alerts WHERE k=?`, fmt.Sprint("new", i)).Scan(&n)
		if old != "" || n != "203.0.113.9" {
			t.Fatalf("old %q new %q", old, n)
		}
		st.db.Close()
	}
}

// In Divert (IPS) mode Suricata logs a dropped request twice, with the same
// time, flow and rule: a "drop" record without the HTTP fields and an "alert"
// record with them. Both are one threat, which keeps the real sender.
func TestParseAlertsMergesDivertDropAndAlert(t *testing.T) {
	raw := []byte(`{"rows":[
	 {"timestamp":"2026-12-13T21:50:20.498447+0100","flow_id":7,"event_type":"drop","src_ip":"10.99.0.2","src_port":35846,"dest_ip":"192.168.1.53","dest_port":8123,"proto":"TCP","alert":"ET INFO Request to Hidden Environment File - Inbound","alert_sid":2031502,"alert_action":"blocked","direction":"to_server"},
	 {"timestamp":"2026-12-13T21:50:20.498447+0100","flow_id":7,"event_type":"alert","src_ip":"10.99.0.2","src_port":35846,"dest_ip":"192.168.1.53","dest_port":8123,"proto":"TCP","alert":"ET INFO Request to Hidden Environment File - Inbound","alert_sid":2031502,"alert_action":"blocked","direction":"to_server","http":{"url":"/.env","xff":"203.0.113.9"}}]}`)
	al, err := ParseAlerts(raw, nil)
	if err != nil || len(al) != 1 {
		t.Fatal(err, len(al))
	}
	if al[0].Real != "203.0.113.9" || al[0].Action != "blocked" {
		t.Fatalf("got real %q action %q", al[0].Real, al[0].Action)
	}
}

// Divert mode does not say on which interface a packet came in: fwdash names
// it from the addresses, the private source first.
func TestAlertIfaceFromAddresses(t *testing.T) {
	a, _ := newTestApp(t)
	_, wg, _ := net.ParseCIDR("10.99.0.1/30")
	_, lan, _ := net.ParseCIDR("192.168.1.1/24")
	a.ifnets = []ifNet{{name: "VPSTunnel", device: "wg3", net: wg}, {name: "LAN", device: "em0", net: lan}}
	for _, c := range []struct{ src, dst, want string }{
		{"10.99.0.2", "192.168.1.53", "VPSTunnel"},
		{"192.168.1.53", "10.99.0.2", "LAN"},
		{"203.0.113.9", "192.168.1.53", "LAN"},
		{"203.0.113.9", "198.51.100.4", ""},
	} {
		if got := a.alertIface(c.src, c.dst); got != c.want {
			t.Errorf("alertIface(%s, %s) = %q, want %q", c.src, c.dst, got, c.want)
		}
	}
}
