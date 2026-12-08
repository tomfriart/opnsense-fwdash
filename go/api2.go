package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (a *App) extraRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/device", a.handleDevice)
	mux.HandleFunc("/api/mute", a.handleMute)
	mux.HandleFunc("/api/alerts/high", a.handleHighAlerts)
	mux.HandleFunc("/api/threats", a.handleThreats)
	mux.HandleFunc("/api/alerts/hide", a.handleHideAlert)
	mux.HandleFunc("/api/gw", a.handleGW)
	mux.HandleFunc("/api/export", a.handleExport)
	mux.HandleFunc("/api/summary", a.handleSummary)
}

// ---------- device detail ----------

type Dest struct {
	IP     string `json:"ip"`
	CC     string `json:"cc"`
	Org    string `json:"org"`
	Domain string `json:"domain,omitempty"`
	Host   string `json:"host,omitempty"`
	Bytes  int64  `json:"bytes"`
}

func (a *App) handleDevice(w http.ResponseWriter, r *http.Request) {
	ip := net.ParseIP(r.URL.Query().Get("ip"))
	if ip == nil {
		jsonErr(w, 400, "invalid IP")
		return
	}
	ipS := ip.String()
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	db := a.st.db
	now := time.Now()
	week := now.Add(-7 * 24 * time.Hour).UnixMilli()
	out := map[string]any{"ip": ipS}

	for _, d := range a.deviceList() {
		if d.IP == ipS {
			out["device"] = d
		}
	}
	a.mu.RLock()
	out["name"] = a.nameOf(ipS)
	for _, t := range a.talkers {
		if t.IP == ipS {
			out["now"] = t
		}
	}
	a.mu.RUnlock()

	// data use per local day, last 7 days (oldest first)
	type day struct {
		Day  string `json:"day"`
		Down int64  `json:"down"`
		Up   int64  `json:"up"`
	}
	days := make([]day, 7)
	start := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).AddDate(0, 0, -6)
	for i := range days {
		days[i].Day = start.AddDate(0, 0, i).Format("Mon 2 Jan")
	}
	if rows, err := db.QueryContext(ctx, `SELECT ts, down, up FROM clients WHERE ip=? AND ts>=?`, ipS, start.UnixMilli()); err == nil {
		for rows.Next() {
			var ts, d, u int64
			rows.Scan(&ts, &d, &u)
			t := time.UnixMilli(ts)
			i := int(time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location()).Sub(start).Hours()/24 + 0.5)
			if i >= 0 && i < 7 {
				days[i].Down += d
				days[i].Up += u
			}
		}
		rows.Close()
	}
	out["days"] = days

	dests := []Dest{}
	if rows, err := db.QueryContext(ctx, `SELECT remote, cc, SUM(bytes) b FROM peers WHERE client=? AND ts>=? GROUP BY remote ORDER BY b DESC LIMIT 15`, ipS, week); err == nil {
		for rows.Next() {
			var d Dest
			rows.Scan(&d.IP, &d.CC, &d.Bytes)
			d.Org = a.geo.Lookup(d.IP).Org
			d.Domain = a.domains.lookup(ipS, d.IP)
			if d.Domain == "" {
				d.Host = a.hosts.get(d.IP)
			}
			dests = append(dests, d)
		}
		rows.Close()
	}
	out["dests"] = dests
	out["dnsBypass"] = a.dnsBypassList(ipS)
	out["newBehaviour"] = a.newBehaviourList(ipS)
	out["domains"] = a.topDomains(ctx, ipS)

	type cc struct {
		CC        string `json:"cc"`
		Bytes     int64  `json:"bytes"`
		FirstSeen int64  `json:"firstSeen"`
	}
	ccs := map[string]*cc{}
	if rows, err := db.QueryContext(ctx, `SELECT cc, first_seen FROM client_cc WHERE ip=?`, ipS); err == nil {
		for rows.Next() {
			c := &cc{}
			rows.Scan(&c.CC, &c.FirstSeen)
			ccs[c.CC] = c
		}
		rows.Close()
	}
	if rows, err := db.QueryContext(ctx, `SELECT cc, SUM(bytes) FROM peers WHERE client=? AND ts>=? GROUP BY cc`, ipS, week); err == nil {
		for rows.Next() {
			var k string
			var b int64
			rows.Scan(&k, &b)
			if ccs[k] == nil {
				ccs[k] = &cc{CC: k}
			}
			ccs[k].Bytes = b
		}
		rows.Close()
	}
	list := []*cc{}
	for _, c := range ccs {
		list = append(list, c)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Bytes > list[j].Bytes })
	out["countries"] = list
	a.mu.RLock()
	out["learningSince"] = a.clientSince[ipS]
	a.mu.RUnlock()

	var blocked int64
	db.QueryRowContext(ctx, `SELECT COUNT(*) FROM fw WHERE src=? AND action='block' AND ts>=?`, ipS, week).Scan(&blocked)
	out["blocked7d"] = blocked
	type blk struct {
		Dst   string `json:"dst"`
		Dport int    `json:"dport"`
		Rule  string `json:"rule"`
		N     int64  `json:"n"`
	}
	blks := []blk{}
	if rows, err := db.QueryContext(ctx, `SELECT dst, dport, rule, COUNT(*) n FROM fw WHERE src=? AND action='block' AND ts>=? GROUP BY dst, dport, rule ORDER BY n DESC LIMIT 10`, ipS, week); err == nil {
		for rows.Next() {
			var b blk
			rows.Scan(&b.Dst, &b.Dport, &b.Rule, &b.N)
			blks = append(blks, b)
		}
		rows.Close()
	}
	out["blocks"] = blks
	writeJSON(w, out)
}

// ---------- muted signatures ----------

func (a *App) handleMute(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		SID  int    `json:"sid"`
		Sig  string `json:"sig"`
		Mute bool   `json:"mute"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || req.SID <= 0 {
		jsonErr(w, 400, "bad request")
		return
	}
	if len(req.Sig) > 300 {
		req.Sig = req.Sig[:300]
	}
	if err := a.SetMuted(req.SID, req.Sig, req.Mute); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// ---------- gateway history ----------

func (a *App) handleGW(w http.ResponseWriter, r *http.Request) {
	dur, bucket := rangeOf(r.URL.Query().Get("range"))
	since := time.Now().Add(-dur).UnixMilli()
	b := bucket * 1000
	rows, err := a.st.db.QueryContext(r.Context(), `SELECT (ts/?)*? t, name, AVG(CASE WHEN delay>=0 THEN delay END), AVG(CASE WHEN loss>=0 THEN loss END), SUM(down>0)
		FROM gw WHERE ts>=? GROUP BY t, name ORDER BY t`, b, b, since)
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	type pt struct {
		TS    int64    `json:"ts"`
		Delay *float64 `json:"delay"`
		Loss  *float64 `json:"loss"`
		Down  int64    `json:"down"`
	}
	series := map[string][]pt{}
	for rows.Next() {
		var p pt
		var name string
		rows.Scan(&p.TS, &name, &p.Delay, &p.Loss, &p.Down)
		series[name] = append(series[name], p)
	}
	writeJSON(w, map[string]any{"from": since, "bucket": bucket, "series": series})
}

// ---------- CSV export ----------

func (a *App) handleExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	kind := q.Get("kind")
	dur, _ := rangeOf(q.Get("range"))
	since := time.Now().Add(-dur).UnixMilli()
	var sqlq string
	var head []string
	args := []any{since}
	switch kind {
	case "fw":
		head = []string{"time", "action", "interface", "dir", "proto", "src", "sport", "dst", "dport", "rule", "country"}
		sqlq = `SELECT ts, action, iface, dir, proto, src, sport, dst, dport, rule, cc FROM fw WHERE ts>=?`
		if act := q.Get("action"); act == "block" || act == "pass" {
			sqlq += ` AND action=?`
			args = append(args, act)
		}
		if ifc := q.Get("iface"); ifc != "" {
			sqlq += ` AND iface=?`
			args = append(args, ifc)
		}
		if s := strings.TrimSpace(q.Get("q")); s != "" {
			sqlq += ` AND (src LIKE ? OR dst LIKE ? OR rule LIKE ? OR CAST(dport AS TEXT)=?)`
			l := "%" + s + "%"
			args = append(args, l, l, l, s)
		}
	case "alerts":
		head = []string{"time", "severity", "sid", "signature", "class", "proto", "src", "sport", "dst", "dport", "country", "action", "interface"}
		sqlq = `SELECT ts, sev, sid, sig, class, proto, src, sport, dst, dport, cc, action, iface FROM alerts WHERE ts>=?`
	case "traffic":
		head = []string{"minute", "interface", "bytes_in", "bytes_out"}
		sqlq = `SELECT ts, iface, bin, bout FROM traffic WHERE ts>=?`
	case "clients":
		head = []string{"minute", "ip", "name", "bytes_down", "bytes_up"}
		sqlq = `SELECT ts, ip, '', down, up FROM clients WHERE ts>=?`
	case "peers":
		head = []string{"minute", "client", "name", "remote", "country", "bytes"}
		sqlq = `SELECT ts, client, '', remote, cc, bytes FROM peers WHERE ts>=?`
	default:
		jsonErr(w, 400, "kind must be fw, alerts, traffic, clients or peers")
		return
	}
	rows, err := a.st.db.QueryContext(r.Context(), sqlq+` ORDER BY ts`, args...)
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	names := a.displayNames()
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="fwdash-%s-%s-%s.csv"`, kind, q.Get("range"), time.Now().Format("2006-01-02-1504")))
	cw := csv.NewWriter(w)
	cw.Write(head)
	vals := make([]any, len(head))
	ptrs := make([]any, len(head))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			break
		}
		rec := make([]string, len(head))
		for i, v := range vals {
			switch x := v.(type) {
			case nil:
			case int64:
				rec[i] = strconv.FormatInt(x, 10)
			case float64:
				rec[i] = strconv.FormatFloat(x, 'f', -1, 64)
			case []byte:
				rec[i] = string(x)
			default:
				rec[i] = fmt.Sprint(x)
			}
		}
		if ts, err := strconv.ParseInt(rec[0], 10, 64); err == nil {
			rec[0] = time.UnixMilli(ts).Format("2006-01-02 15:04:05")
		}
		if head[2] == "name" {
			rec[2] = names[rec[1]]
		}
		for i, s := range rec {
			rec[i] = csvSafe(s)
		}
		cw.Write(rec)
	}
	cw.Flush()
}

// ---------- summary ----------

func (a *App) handleSummary(w http.ResponseWriter, r *http.Request) {
	dur, _ := rangeOf(r.URL.Query().Get("range"))
	title, body := a.Summary(r.Context(), dur)
	if r.Method == "POST" {
		sent := a.notif.deliver(a.notif.Settings(), title, body, false)
		writeJSON(w, map[string]string{"title": title, "body": body, "sent": sent})
		return
	}
	writeJSON(w, map[string]string{"title": title, "body": body})
}

// ---------- notification list ----------

func (a *App) handleNotifyList(w http.ResponseWriter, r *http.Request) {
	before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 200 {
		limit = 30
	}
	writeJSON(w, map[string]any{"items": a.st.Notifications(before, limit), "total": a.st.CountNotifications()})
}

func (a *App) handleNotifyDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		ID  int64 `json:"id"`
		All bool  `json:"all"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil || (req.ID <= 0 && !req.All) {
		jsonErr(w, 400, "give an id or all")
		return
	}
	id := req.ID
	if req.All {
		id = 0
	}
	if err := a.st.DeleteNotifications(id); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "total": a.st.CountNotifications()})
}

// csvSafe guards against formula injection when the export is opened in a
// spreadsheet: device names come from DHCP, so a device could call itself
// "=HYPERLINK(...)". Numbers and IP addresses are left alone.
func csvSafe(s string) string {
	if s == "" || !strings.ContainsRune("=+-@\t\r", rune(s[0])) || net.ParseIP(s) != nil {
		return s
	}
	if _, err := strconv.ParseFloat(s, 64); err == nil {
		return s
	}
	return "'" + s
}
