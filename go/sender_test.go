package main

// The real sender shown everywhere (lists, IP details, map, export), and the
// daily database copy.

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func tunnelApp(t *testing.T) (*App, *Store) {
	a, st := newTestApp(t)
	_, wg, _ := net.ParseCIDR("10.99.0.1/30")
	_, lan, _ := net.ParseCIDR("192.168.1.1/24")
	a.ifnets = []ifNet{{name: "VPSTunnel", device: "wg3", net: wg}, {name: "LAN", device: "em0", net: lan}}
	return a, st
}

func TestListsCarryRealSenderAndWay(t *testing.T) {
	a, st := tunnelApp(t)
	now := time.Now().UnixMilli()
	st.AddAlert(Alert{TS: now - 1000, Key: "h", SID: 7, Sig: "ET WEB probe", Sev: "High", Src: "10.99.0.2", Dst: "192.168.1.53", Dport: 8123, Real: "203.0.113.9"})
	st.AddAlert(Alert{TS: now - 500, Key: "l", SID: 8, Sig: "ET INFO", Sev: "Low", Src: "192.168.1.20", Dst: "192.168.1.1"})
	list := a.queryAlerts(t.Context(), `WHERE ts>=? ORDER BY ts DESC`, now-60000)
	if len(list) != 2 || list[0].Real != "203.0.113.9" || list[0].Via != "VPSTunnel (wg3)" || list[1].Via != "" {
		t.Fatalf("threat list: %+v", list)
	}
	pins := a.highAlerts(httptest.NewRequest("GET", "/api/alerts/high", nil))
	if len(pins) != 1 || pins[0].Real != "203.0.113.9" || pins[0].Via != "VPSTunnel (wg3)" {
		t.Fatalf("pinned: %+v", pins)
	}
}

func TestMapPlacesTheRealSender(t *testing.T) {
	for _, c := range []struct {
		al   Alert
		want string
	}{
		{Alert{Src: "10.99.0.2", Dst: "192.168.1.53", Real: "203.0.113.9"}, "203.0.113.9"},
		{Alert{Src: "198.51.100.4", Dst: "192.168.1.53"}, "198.51.100.4"},
		{Alert{Src: "192.168.1.20", Dst: "198.51.100.4"}, "198.51.100.4"},
	} {
		if got := alertRemote(c.al); got != c.want {
			t.Errorf("alertRemote(%+v) = %s, want %s", c.al, got, c.want)
		}
	}
}

func TestIPDetailsFindRealSender(t *testing.T) {
	a, st := tunnelApp(t)
	a.opn = NewOPN("http://127.0.0.1:1", "k", "s", false) // the blocklist lookup fails fast
	now := time.Now().UnixMilli()
	for i := 0; i < 3; i++ {
		st.AddAlert(Alert{TS: now - int64(i), Key: fmt.Sprint("k", i), SID: 7, Sig: "ET WEB probe", Sev: "Low", Src: "10.99.0.2", Dst: "192.168.1.53", Real: "203.0.113.9"})
	}
	w := httptest.NewRecorder()
	a.handleIP(w, httptest.NewRequest("GET", "/api/ip?ip=203.0.113.9", nil))
	var out struct {
		Threats int64  `json:"threats24h"`
		Via     string `json:"viaProxy"`
		Events  []struct {
			Kind, Text string
		} `json:"events"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err, w.Body.String())
	}
	if out.Threats != 3 || out.Via != "VPSTunnel (wg3)" || len(out.Events) != 3 || out.Events[0].Kind != "THREAT" {
		t.Fatalf("ip details: %+v", out)
	}
}

func TestExportHasRealSender(t *testing.T) {
	a, st := tunnelApp(t)
	st.AddAlert(Alert{TS: time.Now().UnixMilli(), Key: "x", SID: 7, Sig: "ET WEB probe", Sev: "Low", Src: "10.99.0.2", Dst: "192.168.1.53", Real: "203.0.113.9"})
	w := httptest.NewRecorder()
	a.handleExport(w, httptest.NewRequest("GET", "/api/export?kind=alerts&range=24h", nil))
	lines := strings.Split(strings.TrimSpace(w.Body.String()), "\n")
	if len(lines) != 2 || !strings.HasSuffix(lines[0], ",real_sender") || !strings.HasSuffix(lines[1], ",203.0.113.9") {
		t.Fatalf("export:\n%s", w.Body.String())
	}
}

func TestDailyBackup(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(filepath.Join(dir, "fwdash.db"), 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer st.db.Close()
	st.AddAlert(Alert{TS: 1, Key: "a", Src: "10.99.0.2"})
	bdir := filepath.Join(dir, "backups")
	day := time.Date(2026, 12, 1, 4, 0, 0, 0, time.Local)
	for i := 0; i < 5; i++ {
		f, err := st.Backup(bdir, 3, day.AddDate(0, 0, i))
		if err != nil || f == "" {
			t.Fatalf("day %d: %q %v", i, f, err)
		}
	}
	if f, err := st.Backup(bdir, 3, day.AddDate(0, 0, 4).Add(5*time.Hour)); f != "" || err != nil {
		t.Fatalf("a second copy on the same day: %q %v", f, err)
	}
	files, _ := filepath.Glob(filepath.Join(bdir, "fwdash-*.db"))
	if len(files) != 3 || !strings.HasSuffix(files[0], "fwdash-2026-12-03.db") || !strings.HasSuffix(files[2], "fwdash-2026-12-05.db") {
		t.Fatalf("kept: %v", files)
	}
	db, err := sql.Open("sqlite", "file:"+files[2])
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if db.QueryRow(`SELECT COUNT(*) FROM alerts`).Scan(&n); n != 1 {
		t.Fatalf("the copy has %d alerts", n)
	}
}

func TestUpgradeKeepsACopyFirst(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fwdash.db")
	db, _ := sql.Open("sqlite", "file:"+path)
	if _, err := db.Exec(`CREATE TABLE alerts(ts INTEGER, k TEXT UNIQUE, sid INTEGER, sig TEXT, sev TEXT, class TEXT, proto TEXT, src TEXT, sport INTEGER, dst TEXT, dport INTEGER, cc TEXT, action TEXT, iface TEXT)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	st, err := OpenStore(path, 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	st.db.Close()
	files, _ := filepath.Glob(filepath.Join(dir, "backups", "fwdash-before-upgrade-*.db"))
	if len(files) != 1 {
		t.Fatalf("copies before the upgrade: %v", files)
	}
	old, _ := sql.Open("sqlite", "file:"+files[0])
	defer old.Close()
	var cols int
	old.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('alerts') WHERE name='real_src'`).Scan(&cols)
	if cols != 0 {
		t.Fatal("the copy is not from before the upgrade")
	}
}
