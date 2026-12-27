package main

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// seedReportData fills every table the panels read, with fake data.
func seedReportData(t *testing.T) (*App, http.Handler) {
	t.Helper()
	a := testApp(t)
	st := a.st
	now := time.Now()
	db := st.db
	for i := 0; i < 40; i++ {
		ts := now.Add(-time.Duration(i) * 7 * time.Minute).UnixMilli()
		act := "block"
		if i%4 == 0 {
			act = "pass"
		}
		src := "203.0.113." + itoa(1+i%5)
		db.Exec(`INSERT INTO fw VALUES(?,?,?,?,?,?,?,?,?,?,?)`, ts, act, "WAN", "in", "tcp", src, 40000+i, "192.0.2.1", 22+i%3, "Block GeoIP", "DE")
		db.Exec(`INSERT INTO traffic VALUES(?,?,?,?)`, ts, "WAN", 1000000+i, 50000)
		db.Exec(`INSERT INTO clients(ts,ip,down,up) VALUES(?,?,?,?)`, ts, "192.168.1.10", 600000, 20000)
		db.Exec(`INSERT INTO clients(ts,ip,down,up) VALUES(?,?,?,?)`, ts, "192.168.1.11", 300000, 10000)
		db.Exec(`INSERT INTO countries VALUES(?,?,?)`, ts, "US", 700000)
		db.Exec(`INSERT INTO peers VALUES(?,?,?,?,?)`, ts, "192.168.1.10", "198.51.100.7", "US", 500000)
		db.Exec(`INSERT INTO gw VALUES(?,?,?,?,?)`, ts, "WAN_DHCP", 9.5+float64(i%3), 0.0, 0)
	}
	sevs := []string{"High", "Med", "Low"}
	for i := 0; i < 12; i++ {
		db.Exec(`INSERT INTO alerts(ts,k,sid,sig,sev,class,proto,src,sport,dst,dport,cc,action,iface) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			now.Add(-time.Duration(i)*13*time.Minute).UnixMilli(), "k"+itoa(i), 2000+i%3, "ET SCAN test "+itoa(i%3), sevs[i%3], "Attempted recon", "TCP", "203.0.113.9", 5555, "192.0.2.1", 443, "CN", "allowed", "WAN")
	}
	db.Exec(`INSERT INTO client_daily VALUES(?,?,?,?)`, now.Format("2006-01-02"), "192.168.1.10", 5e9, 1e9)
	db.Exec(`INSERT INTO client_daily VALUES(?,?,?,?)`, now.AddDate(0, 0, -1).Format("2006-01-02"), "192.168.1.11", 2e9, 1e8)
	st.rollup(now)
	ok := true
	a.mu.Lock()
	a.custom["192.168.1.10"] = "Laptop"
	a.rules = []RuleUse{{Desc: "Block GeoIP", Iface: "WAN", Action: "Block", Enabled: true, HasStats: true, Packets: 99}, {Desc: "Old rule", Action: "Pass", Enabled: false}}
	a.more.Exposure = []Exposed{{Kind: "forward", Desc: "web", Iface: "WAN", Proto: "tcp", Port: "443", Target: "192.168.1.20", Enabled: true}}
	a.more.Certs = []Cert{{Name: "web", CN: "example.test", Expires: now.Add(20 * 24 * time.Hour).UnixMilli(), InUse: true, ACME: true, AutoOn: true, RenewOK: &ok}}
	a.more.Logins = []Login{{TS: now.UnixMilli(), User: "root", Service: "WebGui", From: "192.168.1.10", OK: true}}
	a.health = Health{Version: "OPNsense 26.7.1", CPU: 12, MemPct: 40, Gateways: []Gateway{{Name: "WAN_DHCP", Status: "Online", Delay: 9.5, Online: true}}}
	a.blocked = Blocked{Mode: "deny", Countries: []string{"CN", "RU"}}
	a.mu.Unlock()
	return a, a.Routes(http.NotFoundHandler())
}

func getURL(t *testing.T, h http.Handler, url string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", url, nil))
	return rec
}

func TestEveryPanelBuildsForEveryRange(t *testing.T) {
	_, h := seedReportData(t)
	for _, p := range panelOrder {
		for _, rg := range []string{"15m", "24h", "30d", "month"} {
			rec := getURL(t, h, "/api/panel?id="+p.ID+"&range="+rg)
			if rec.Code != 200 {
				t.Fatalf("%s %s: %d %s", p.ID, rg, rec.Code, rec.Body.String())
			}
			var r Report
			if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
				t.Fatalf("%s: %v", p.ID, err)
			}
			if r.ID != p.ID || r.Title == "" || r.Sections == nil {
				t.Fatalf("%s: incomplete report %+v", p.ID, r)
			}
			for _, s := range r.Sections {
				if c := s.Chart; c != nil && len(c.T) > 0 { // a report draws it from these numbers
					if c.W = chartWide; !strings.HasPrefix(chartSVG(c), "<svg") {
						t.Fatalf("%s: chart %s cannot be drawn", p.ID, c.ID)
					}
				}
				if s.Table != nil && s.Table.Rows == nil {
					t.Fatalf("%s: table %s rows null", p.ID, s.Table.ID)
				}
			}
		}
	}
}

func panelJSON(t *testing.T, h http.Handler, url string) Report {
	t.Helper()
	rec := getURL(t, h, url)
	if rec.Code != 200 {
		t.Fatalf("%s: %d %s", url, rec.Code, rec.Body.String())
	}
	var r Report
	json.Unmarshal(rec.Body.Bytes(), &r)
	return r
}

func tableOf(r Report, id string) *Table {
	for _, s := range r.Sections {
		if s.Table != nil && s.Table.ID == id {
			return s.Table
		}
	}
	return nil
}

func TestFirewallLogFiltersSortsAndPages(t *testing.T) {
	_, h := seedReportData(t)
	// six hours: counted from the single entries, every column sorts
	now := time.Now()
	six := fmt.Sprintf("range=custom&from=%d&to=%d", now.Add(-rawSpan+time.Minute).UnixMilli(), now.Add(time.Minute).UnixMilli())
	r := panelJSON(t, h, "/api/panel?id=fwlog&"+six+"&action=pass")
	log := tableOf(r, "log")
	if log == nil || log.Total != 10 {
		t.Fatalf("pass filter: %+v", log)
	}
	for _, row := range log.Rows {
		if row[1].V != "pass" {
			t.Fatalf("a %v row with action=pass", row[1].V)
		}
	}
	r = panelJSON(t, h, "/api/panel?id=fwlog&"+six+"&table=log&limit=5&offset=10&sort=9&desc=1")
	log = tableOf(r, "log")
	if log.Total != 40 || len(log.Rows) != 5 || log.Offset != 10 || log.Sort != 9 || !log.Desc {
		t.Fatalf("page: total %d rows %d off %d sort %d", log.Total, len(log.Rows), log.Offset, log.Sort)
	}
	if log.Rows[0][9].V.(float64) < log.Rows[4][9].V.(float64) {
		t.Fatal("not sorted by destination port, descending")
	}
	// page 3 of 5 rows is rows 10..14 of the whole list
	all := tableOf(panelJSON(t, h, "/api/panel?id=fwlog&"+six+"&limit=40"), "log")
	page := tableOf(panelJSON(t, h, "/api/panel?id=fwlog&"+six+"&table=log&limit=5&offset=10"), "log")
	if len(all.Rows) != 40 || page.Rows[0][0].V != all.Rows[10][0].V || page.Rows[4][0].V != all.Rows[14][0].V {
		t.Fatalf("offset not applied: page starts %v, want %v", page.Rows[0][0].V, all.Rows[10][0].V)
	}
	// a sort that is not a column number is ignored, not run as SQL
	r = panelJSON(t, h, "/api/panel?id=fwlog&"+six+"&table=log&sort=ts;DROP%20TABLE%20fw")
	if tableOf(r, "log").Total != 40 {
		t.Fatal("odd sort value broke the query")
	}
	r = panelJSON(t, h, "/api/panel?id=fwlog&"+six+"&q=203.0.113.3")
	if tableOf(r, "log").Total != 8 {
		t.Fatalf("search: %d", tableOf(r, "log").Total)
	}
	// names come with the addresses
	r = panelJSON(t, h, "/api/panel?id=traffic&range=24h")
	if tableOf(r, "devices").Rows[0][0].N != "Laptop" {
		t.Fatalf("device name missing: %+v", tableOf(r, "devices").Rows[0][0])
	}
}

// Over six hours the log view counts from the hourly totals and lists by time
// only: on a busy firewall anything else reads millions of entries.
func TestFirewallLogLongRangeUsesHourlyTotals(t *testing.T) {
	a, h := seedReportData(t)
	a.st.rollup(time.Now())
	r := panelJSON(t, h, "/api/panel?id=fwlog&range=24h&table=log&sort=9&desc=1")
	log := tableOf(r, "log")
	if log == nil || log.Total != 40 || len(log.Rows) == 0 {
		t.Fatalf("long range: %+v", log)
	}
	if log.Sort != -1 || !log.Cols[9].NoSort || log.Cols[0].NoSort {
		t.Fatalf("only time sorts on a long range: sort %d", log.Sort)
	}
	if r.Stats[0].Value != "40" || r.Stats[3].Value != "—" {
		t.Fatalf("stats: %+v", r.Stats)
	}
	// a text search still works, counted from the entries
	if n := tableOf(panelJSON(t, h, "/api/panel?id=fwlog&range=24h&q=203.0.113.3"), "log").Total; n != 8 {
		t.Fatalf("search: %d", n)
	}
}

func TestCustomRangeAndBadInput(t *testing.T) {
	_, h := seedReportData(t)
	now := time.Now()
	from := now.Add(-30 * time.Minute).UnixMilli()
	r := panelJSON(t, h, "/api/panel?id=fwlog&range=custom&from="+itoa(int(from))+"&to="+itoa(int(now.UnixMilli())))
	if n := tableOf(r, "log").Total; n != 5 { // rows every 7 minutes: 0, 7, 14, 21, 28
		t.Fatalf("custom 30 min: %d rows", n)
	}
	if getURL(t, h, "/api/panel?id=nope").Code != 404 {
		t.Fatal("unknown panel")
	}
	if getURL(t, h, "/api/panel?id=fwlog&range=custom&from=5&to=1").Code != 400 {
		t.Fatal("backwards range")
	}
	if getURL(t, h, "/api/report?panels=fwlog&format=pdf").Code != 400 {
		t.Fatal("unknown format")
	}
	if getURL(t, h, "/api/report?panels=fwlog,nope&format=csv").Code != 400 {
		t.Fatal("unknown panel in a report")
	}
}

func TestExportsHaveAllRows(t *testing.T) {
	_, h := seedReportData(t)
	// one table: every row, whatever the page size of the big view
	rec := getURL(t, h, "/api/report?panels=fwlog&format=csv&only=log&range=24h&limit=5")
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Disposition"), ".csv") {
		t.Fatalf("csv: %d %v", rec.Code, rec.Header())
	}
	recs, err := csv.NewReader(rec.Body).ReadAll()
	if err != nil || len(recs) != 41 {
		t.Fatalf("csv rows %d %v", len(recs), err)
	}
	// a panel with several tables: a zip
	rec = getURL(t, h, "/api/report?panels=fwlog&format=csv&range=24h")
	if rec.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("zip: %v", rec.Header())
	}
	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range zr.File {
		if f.Name == "fwlog-log.csv" {
			rc, _ := f.Open()
			b, _ := io.ReadAll(rc)
			rc.Close()
			found = strings.Count(string(b), "\n") == 41
		}
	}
	if !found {
		t.Fatal("fwlog-log.csv missing or short in the zip")
	}
	// everything as HTML and TXT
	rec = getURL(t, h, "/api/report?panels=all&format=html&range=24h")
	body := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("html %d", rec.Code)
	}
	for _, p := range panelOrder {
		if !strings.Contains(body, `id="p-`+p.ID+`"`) {
			t.Fatalf("html report lacks %s", p.ID)
		}
	}
	if strings.Contains(body, "could not be read") {
		t.Fatal("a panel failed in the report")
	}
	rec = getURL(t, h, "/api/report?panels=all&format=txt&range=7d")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Firewall log") || !strings.Contains(rec.Body.String(), "203.0.113.1") {
		t.Fatalf("txt %d", rec.Code)
	}
}

func TestLongRangeUsesRollups(t *testing.T) {
	_, h := seedReportData(t)
	r := panelJSON(t, h, "/api/panel?id=overview&range=30d")
	if !r.Long {
		t.Fatal("30 days should use the hourly totals")
	}
	var blocks string
	for _, s := range r.Stats {
		if s.Label == "Blocked" {
			blocks = s.Value
		}
	}
	if blocks != "30" {
		t.Fatalf("blocks from rollups: %q", blocks)
	}
}

func TestFirewallLogHidesAPolicy(t *testing.T) {
	a, h := seedReportData(t)
	// 1 hour: the raw log (longer ranges count from the hourly totals, rolled up before this entry)
	a.st.db.Exec(`INSERT INTO fw VALUES(?,?,?,?,?,?,?,?,?,?,?)`, time.Now().Add(-time.Minute).UnixMilli(), "block", "WAN", "in", "udp", "203.0.113.5", 5000, "192.0.2.9", 53, "Noisy policy", "NL")
	p := panelJSON(t, h, "/api/panel?id=fwlog&range=1h")
	all := tableOf(p, "log").Total
	if n := tableOf(panelJSON(t, h, "/api/panel?id=fwlog&range=1h&hide=Noisy+policy"), "log").Total; n != all-1 {
		t.Fatalf("hide=Noisy policy: %d rows, want %d", n, all-1)
	}
	found := false
	for _, f := range p.Filters {
		if f.Key == "hide" {
			for _, o := range f.Options {
				found = found || o[0] == "Noisy policy"
			}
		}
	}
	if !found {
		t.Fatal("no hide filter offering the policy")
	}
}

// Passes to and from OPNsense itself (fwdash polling the API, the firewall's
// own outbound traffic) flood the log; they are hidden unless asked for.
// Blocks of traffic to the firewall always stay.
func TestFirewallLogHidesFirewallsOwnPasses(t *testing.T) {
	a, h := seedReportData(t)
	a.mu.Lock()
	a.fwIPs = map[string]bool{"192.0.2.1": true} // the seeded rows all go to 192.0.2.1
	a.mu.Unlock()
	if n := tableOf(panelJSON(t, h, "/api/panel?id=fwlog&range=24h"), "log").Total; n != 30 {
		t.Fatalf("default: %d rows, want the 30 blocks only", n)
	}
	if n := tableOf(panelJSON(t, h, "/api/panel?id=fwlog&range=24h&own=show"), "log").Total; n != 40 {
		t.Fatalf("own=show: %d rows, want 40", n)
	}
}
