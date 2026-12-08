package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------- SSE hub to browsers ----------

type Hub struct {
	mu   sync.Mutex
	subs map[chan []byte]struct{}
}

func NewHub() *Hub { return &Hub{subs: map[chan []byte]struct{}{}} }

func (h *Hub) Send(event string, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	msg := []byte("event: " + event + "\ndata: " + string(b) + "\n\n")
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.subs {
		select {
		case c <- msg:
		default: // slow browser: drop rather than block collectors
		}
	}
}

func (h *Hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", 500)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	c := make(chan []byte, 512)
	h.mu.Lock()
	h.subs[c] = struct{}{}
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.subs, c)
		h.mu.Unlock()
	}()
	w.Write([]byte(": connected\n\n"))
	fl.Flush()
	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case m := <-c:
			if _, err := w.Write(m); err != nil {
				return
			}
			fl.Flush()
		case <-ping.C:
			if _, err := w.Write([]byte(": ping\n\n")); err != nil {
				return
			}
			fl.Flush()
		}
	}
}

// ---------- helpers ----------

func itoa(n int) string { return strconv.Itoa(n) }

func atoi64(s string) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return n
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(v)
}

func jsonErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// ---------- routes ----------

func (a *App) Routes(static http.Handler) *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("/", static)
	mux.Handle("/api/live", a.hub)
	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		b, err := a.SnapshotJSON()
		if err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(b)
	})
	mux.HandleFunc("/api/history", a.handleHistory)
	mux.HandleFunc("/api/map/blocks", a.handleMapBlocks)
	mux.HandleFunc("/api/ip", a.handleIP)
	mux.HandleFunc("/api/block", a.handleBlock)
	mux.HandleFunc("/api/notify", a.handleNotify)
	mux.HandleFunc("/api/name", a.handleName)
	mux.HandleFunc("/api/notify/test", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			jsonErr(w, 405, "POST only")
			return
		}
		if r.URL.Query().Get("kind") == "firmware" {
			writeJSON(w, map[string]string{"sent": a.notif.TestFirmware()})
			return
		}
		if r.URL.Query().Get("kind") == "zenarmor" {
			writeJSON(w, map[string]string{"sent": a.notif.TestZenarmor()})
			return
		}
		if r.URL.Query().Get("kind") == "threat" {
			writeJSON(w, map[string]string{"sent": a.testThreat(r.Context())})
			return
		}
		writeJSON(w, map[string]string{"sent": a.notif.Test()})
	})
	a.extraRoutes(mux)
	a.moreRoutes(mux)
	mux.HandleFunc("/api/notify/list", a.handleNotifyList)
	mux.HandleFunc("/api/notify/delete", a.handleNotifyDelete)
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	return mux
}

// ---------- history ----------

func rangeOf(s string) (time.Duration, int64) {
	switch s {
	case "24h":
		return 24 * time.Hour, 600
	case "7d":
		return 7 * 24 * time.Hour, 3600
	case "15m":
		return 15 * time.Minute, 60
	case "30d": // from the hourly rollups
		return 30 * 24 * time.Hour, 6 * 3600
	case "1y":
		return 365 * 24 * time.Hour, 24 * 3600
	}
	return time.Hour, 60
}

type TopItem struct {
	Label string `json:"label"`
	Sub   string `json:"sub"`
	N     int64  `json:"n"`
}

func (a *App) handleHistory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	dur, bucket := rangeOf(q.Get("range"))
	now := time.Now()
	since := now.Add(-dur).UnixMilli()
	db := a.st.db
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	out := map[string]any{"range": q.Get("range"), "from": since, "to": now.UnixMilli(), "bucket": bucket}
	// 30 d and 1 y come from the hourly/daily rollups (longhist.go)
	long := isLongRange(q.Get("range"))
	Q := map[string]string{
		"kpiFw":     `SELECT COALESCE(SUM(action='block'),0), COALESCE(SUM(action='pass'),0) FROM fw WHERE ts>=?`,
		"kpiAlerts": `SELECT COALESCE(SUM(sev<>'Low'),0), COALESCE(SUM(sev='High'),0) FROM alerts WHERE ts>=?`,
		"topSrc":    `SELECT src, MAX(cc), COUNT(*) n FROM fw WHERE ts>=? AND action='block' GROUP BY src ORDER BY n DESC LIMIT 5`,
		"topPorts":  `SELECT CAST(dport AS TEXT), MAX(proto), COUNT(*) n FROM fw WHERE ts>=? AND action='block' AND dport>0 GROUP BY dport ORDER BY n DESC LIMIT 5`,
		"topRules":  `SELECT rule, MAX(iface), COUNT(*) n FROM fw WHERE ts>=? AND action='block' GROUP BY rule ORDER BY n DESC LIMIT 5`,
		"ccBlocks":  `SELECT cc, COUNT(*) FROM fw WHERE ts>=? AND action='block' AND cc<>'' AND cc<>'LAN' GROUP BY cc`,
		"ccBytes":   `SELECT cc, SUM(bytes) FROM countries WHERE ts>=? GROUP BY cc`,
		"traffic":   `SELECT (ts/?)*? t, iface, SUM(bin), SUM(bout) FROM traffic WHERE ts>=? GROUP BY t, iface ORDER BY t`,
		"cliTop":    `SELECT ip FROM clients WHERE ts>=? GROUP BY ip ORDER BY SUM(down+up) DESC LIMIT 8`,
		"cliSer":    `SELECT (ts/?)*? t, ip, SUM(down), SUM(up) FROM clients WHERE ts>=? GROUP BY t, ip`,
	}
	daySince := since
	if long {
		daySince = dayStart(since)
		out["longFrom"] = a.st.longFrom(ctx)
		Q = map[string]string{
			"kpiFw":     `SELECT COALESCE(SUM(CASE WHEN action='block' THEN n END),0), COALESCE(SUM(CASE WHEN action='pass' THEN n END),0) FROM fw_h WHERE ts>=?`,
			"kpiAlerts": `SELECT COALESCE(SUM(CASE WHEN sev<>'Low' THEN n END),0), COALESCE(SUM(CASE WHEN sev='High' THEN n END),0) FROM alerts_h WHERE ts>=?`,
			"topSrc":    `SELECT remote, MAX(cc), SUM(n) t FROM fw_src_d WHERE day>=? GROUP BY remote ORDER BY t DESC LIMIT 5`,
			"topPorts":  `SELECT CAST(dport AS TEXT), MAX(proto), SUM(n) t FROM fw_port_d WHERE day>=? GROUP BY dport ORDER BY t DESC LIMIT 5`,
			"topRules":  `SELECT rule, '', SUM(n) t FROM fw_h WHERE ts>=? AND action='block' GROUP BY rule ORDER BY t DESC LIMIT 5`,
			"ccBlocks":  `SELECT cc, SUM(n) FROM fw_h WHERE ts>=? AND action='block' AND cc<>'' AND cc<>'LAN' GROUP BY cc`,
			"ccBytes":   `SELECT cc, SUM(bytes) FROM countries_h WHERE ts>=? GROUP BY cc`,
			"traffic":   `SELECT (ts/?)*? t, iface, SUM(bin), SUM(bout) FROM traffic_h WHERE ts>=? GROUP BY t, iface ORDER BY t`,
			"cliTop":    `SELECT ip FROM clients_h WHERE ts>=? GROUP BY ip ORDER BY SUM(down+up) DESC LIMIT 8`,
			"cliSer":    `SELECT (ts/?)*? t, ip, SUM(down), SUM(up) FROM clients_h WHERE ts>=? GROUP BY t, ip`,
		}
	}

	var blocks, passes, threats, high int64
	db.QueryRowContext(ctx, Q["kpiFw"], since).Scan(&blocks, &passes)
	db.QueryRowContext(ctx, Q["kpiAlerts"]+a.mutedSQL(), since).Scan(&threats, &high)
	out["kpi"] = map[string]int64{"blocks": blocks, "passes": passes, "threats": threats, "high": high}

	top := func(query string, from int64) []TopItem {
		items := []TopItem{}
		rows, err := db.QueryContext(ctx, query, from)
		if err != nil {
			log.Printf("history: %v", err)
			return items
		}
		defer rows.Close()
		for rows.Next() {
			var t TopItem
			var sub sql.NullString
			rows.Scan(&t.Label, &sub, &t.N)
			t.Sub = sub.String
			items = append(items, t)
		}
		return items
	}
	out["topSources"] = top(Q["topSrc"], daySince)
	out["topPorts"] = top(Q["topPorts"], daySince)
	out["topRules"] = top(Q["topRules"], since)

	if q.Get("only") == "tops" {
		writeJSON(w, out)
		return
	}

	// countries: blocks from the log, bytes from top-talker rollups
	geo := map[string]*CountryStat{}
	get := func(cc string) *CountryStat {
		if geo[cc] == nil {
			geo[cc] = &CountryStat{CC: cc}
		}
		return geo[cc]
	}
	if rows, err := db.QueryContext(ctx, Q["ccBlocks"], since); err == nil {
		for rows.Next() {
			var cc string
			var n int64
			rows.Scan(&cc, &n)
			get(cc).Blocks = n
		}
		rows.Close()
	}
	if rows, err := db.QueryContext(ctx, Q["ccBytes"], since); err == nil {
		for rows.Next() {
			var cc string
			var n int64
			rows.Scan(&cc, &n)
			get(cc).Bytes = n
		}
		rows.Close()
	}
	gl := []CountryStat{}
	for _, v := range geo {
		gl = append(gl, *v)
	}
	sort.Slice(gl, func(i, j int) bool { return gl[i].Bytes > gl[j].Bytes })
	out["geo"] = gl

	bms := bucket * 1000
	// interface traffic, bits/s per bucket
	traffic := map[string][]TrafficSample{}
	if rows, err := db.QueryContext(ctx, Q["traffic"], bms, bms, since); err == nil {
		for rows.Next() {
			var t, in, o int64
			var iface string
			rows.Scan(&t, &iface, &in, &o)
			traffic[iface] = append(traffic[iface], TrafficSample{TS: t, In: in * 8 / bucket, Out: o * 8 / bucket})
		}
		rows.Close()
	}
	out["traffic"] = traffic

	// clients: top 8 by volume, each as a series
	var topIPs []string
	if rows, err := db.QueryContext(ctx, Q["cliTop"], since); err == nil {
		for rows.Next() {
			var ip string
			rows.Scan(&ip)
			topIPs = append(topIPs, ip)
		}
		rows.Close()
	}
	isTop := map[string]bool{}
	for _, ip := range topIPs {
		isTop[ip] = true
	}
	series := map[int64]*ClientSample{}
	if rows, err := db.QueryContext(ctx, Q["cliSer"], bms, bms, since); err == nil {
		for rows.Next() {
			var t, d, u int64
			var ip string
			rows.Scan(&t, &ip, &d, &u)
			if !isTop[ip] {
				ip = "other"
			}
			s := series[t]
			if s == nil {
				s = &ClientSample{TS: t, Down: map[string]int64{}, Up: map[string]int64{}}
				series[t] = s
			}
			s.Down[ip] += d * 8 / bucket
			s.Up[ip] += u * 8 / bucket
		}
		rows.Close()
	}
	cs := make([]ClientSample, 0, len(series))
	for _, s := range series {
		cs = append(cs, *s)
	}
	sort.Slice(cs, func(i, j int) bool { return cs[i].TS < cs[j].TS })
	out["clientSer"] = cs
	out["clientTop"] = topIPs

	// latest log rows and alerts in range
	fw := []FwEvent{}
	if rows, err := db.QueryContext(ctx, `SELECT ts, action, iface, dir, proto, src, sport, dst, dport, rule, cc FROM fw WHERE ts>=? ORDER BY ts DESC LIMIT 500`, since); err == nil {
		for rows.Next() {
			var e FwEvent
			rows.Scan(&e.TS, &e.Action, &e.Iface, &e.Dir, &e.Proto, &e.Src, &e.Sport, &e.Dst, &e.Dport, &e.Rule, &e.CC)
			fw = append(fw, e)
		}
		rows.Close()
	}
	for i, j := 0, len(fw)-1; i < j; i, j = i+1, j-1 {
		fw[i], fw[j] = fw[j], fw[i]
	}
	out["fw"] = fw
	ts := a.threatSet(ctx, since, long)
	out["alerts"], out["alertCounts"] = ts.Alerts, ts.Counts
	writeJSON(w, out)
}

func (a *App) queryAlerts(ctx context.Context, where string, args ...any) []Alert {
	out := []Alert{}
	rows, err := a.st.db.QueryContext(ctx, `SELECT ts, sid, sig, sev, class, proto, src, sport, dst, dport, cc, action, iface FROM alerts `+where, args...)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var x Alert
		rows.Scan(&x.TS, &x.SID, &x.Sig, &x.Sev, &x.Class, &x.Proto, &x.Src, &x.Sport, &x.Dst, &x.Dport, &x.CC, &x.Action, &x.Iface)
		out = append(out, x)
	}
	// oldest first, like the live feed
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// ---------- IP details ----------

func (a *App) handleIP(w http.ResponseWriter, r *http.Request) {
	ipS := r.URL.Query().Get("ip")
	ip := net.ParseIP(ipS)
	if ip == nil {
		jsonErr(w, 400, "invalid IP")
		return
	}
	ipS = ip.String()
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	db := a.st.db
	g := a.geo.Lookup(ipS)
	out := map[string]any{"ip": ipS, "geo": g}

	rctx, rcancel := context.WithTimeout(ctx, 2*time.Second)
	if names, err := net.DefaultResolver.LookupAddr(rctx, ipS); err == nil && len(names) > 0 {
		out["rdns"] = strings.TrimSuffix(names[0], ".")
	}
	rcancel()

	a.mu.RLock()
	out["name"] = a.names[ipS]
	out["geoBlocked"] = a.blocked.IsBlocked(g.CC)
	out["geoRules"] = a.blocked.Rules
	a.mu.RUnlock()

	day := time.Now().Add(-24 * time.Hour).UnixMilli()
	var first, last sql.NullInt64
	db.QueryRowContext(ctx, `SELECT MIN(m), MAX(x) FROM (
		SELECT MIN(ts) m, MAX(ts) x FROM fw WHERE src=? UNION ALL
		SELECT MIN(ts), MAX(ts) FROM fw WHERE dst=? UNION ALL
		SELECT MIN(ts), MAX(ts) FROM alerts WHERE src=? OR dst=?)`, ipS, ipS, ipS, ipS).Scan(&first, &last)
	out["firstSeen"], out["lastSeen"] = first.Int64, last.Int64

	var blocks, passes, threats int64
	db.QueryRowContext(ctx, `SELECT COALESCE(SUM(action='block'),0), COALESCE(SUM(action='pass'),0) FROM (
		SELECT action FROM fw WHERE src=? AND ts>=? UNION ALL SELECT action FROM fw WHERE dst=? AND ts>=?)`, ipS, day, ipS, day).Scan(&blocks, &passes)
	db.QueryRowContext(ctx, `SELECT COUNT(*) FROM alerts WHERE (src=? OR dst=?) AND ts>=?`, ipS, ipS, day).Scan(&threats)
	out["blocks24h"], out["passes24h"], out["threats24h"] = blocks, passes, threats

	hourly := make([]int64, 24)
	if rows, err := db.QueryContext(ctx, `SELECT ts FROM fw WHERE src=? AND ts>=? AND action='block'`, ipS, day); err == nil {
		for rows.Next() {
			var ts int64
			rows.Scan(&ts)
			h := int((ts - day) / 3_600_000)
			if h >= 0 && h < 24 {
				hourly[h]++
			}
		}
		rows.Close()
	}
	out["hourly"] = hourly

	ports := []TopItem{}
	if rows, err := db.QueryContext(ctx, `SELECT dport, COUNT(*) n FROM fw WHERE src=? AND dport>0 GROUP BY dport ORDER BY n DESC LIMIT 10`, ipS); err == nil {
		for rows.Next() {
			var p, n int64
			rows.Scan(&p, &n)
			ports = append(ports, TopItem{Label: strconv.FormatInt(p, 10), N: n})
		}
		rows.Close()
	}
	out["ports"] = ports

	type evt struct {
		TS   int64  `json:"ts"`
		Kind string `json:"kind"`
		Text string `json:"text"`
	}
	events := []evt{}
	if rows, err := db.QueryContext(ctx, `SELECT * FROM (
		SELECT ts, action, proto, src, sport, dst, dport, iface, rule FROM fw WHERE src=? ORDER BY ts DESC LIMIT 30)
		UNION ALL SELECT * FROM (
		SELECT ts, action, proto, src, sport, dst, dport, iface, rule FROM fw WHERE dst=? ORDER BY ts DESC LIMIT 30)`, ipS, ipS); err == nil {
		for rows.Next() {
			var ts, sport, dport int64
			var action, proto, src, dst, iface, rule string
			rows.Scan(&ts, &action, &proto, &src, &sport, &dst, &dport, &iface, &rule)
			txt := fmt.Sprintf("%s %s:%d → %s:%d on %s · %s", proto, src, sport, dst, dport, iface, rule)
			events = append(events, evt{ts, strings.ToUpper(action), txt})
		}
		rows.Close()
	}
	for _, al := range a.queryAlerts(ctx, `WHERE src=? OR dst=? ORDER BY ts DESC LIMIT 20`, ipS, ipS) {
		events = append(events, evt{al.TS, "THREAT", al.Sig + " (" + al.Sev + ")"})
	}
	sort.Slice(events, func(i, j int) bool { return events[i].TS > events[j].TS })
	if len(events) > 40 {
		events = events[:40]
	}
	out["events"] = events

	list, err := a.blocklist(ctx)
	if err != nil {
		out["blocklistError"] = err.Error()
	}
	in := false
	for _, x := range list {
		if x == ipS {
			in = true
		}
	}
	out["blocklisted"] = in
	writeJSON(w, out)
}

// ---------- block / unblock via alias fwdash_blocklist ----------

const blocklistAlias = "fwdash_blocklist"

func (a *App) blocklistUUID(ctx context.Context) (string, error) {
	var r struct {
		UUID string `json:"uuid"`
	}
	if err := a.opn.Get(ctx, "/api/firewall/alias/get_alias_u_u_i_d/"+blocklistAlias, &r); err != nil {
		return "", err
	}
	if r.UUID == "" {
		return "", fmt.Errorf("alias %s does not exist in OPNsense", blocklistAlias)
	}
	return r.UUID, nil
}

func (a *App) blocklist(ctx context.Context) ([]string, error) {
	uuid, err := a.blocklistUUID(ctx)
	if err != nil {
		return nil, err
	}
	var r struct {
		Alias struct {
			Content map[string]struct {
				Selected int `json:"selected"`
			} `json:"content"`
		} `json:"alias"`
	}
	if err := a.opn.Get(ctx, "/api/firewall/alias/get_item/"+uuid, &r); err != nil {
		return nil, err
	}
	var out []string
	for k, v := range r.Alias.Content {
		if v.Selected == 1 && k != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out, nil
}

var blockMu sync.Mutex

func (a *App) handleBlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		IP     string `json:"ip"`
		Remove bool   `json:"remove"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		jsonErr(w, 400, "bad request")
		return
	}
	ip := net.ParseIP(req.IP)
	if ip == nil {
		jsonErr(w, 400, "invalid IP")
		return
	}
	if isPrivate(ip) && !req.Remove {
		jsonErr(w, 400, "refusing to block a private/LAN address")
		return
	}
	ipS := ip.String()
	blockMu.Lock()
	defer blockMu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	uuid, err := a.blocklistUUID(ctx)
	if err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	list, err := a.blocklist(ctx)
	if err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	set := map[string]bool{}
	for _, x := range list {
		set[x] = true
	}
	if req.Remove {
		delete(set, ipS)
	} else {
		set[ipS] = true
	}
	var content []string
	for k := range set {
		content = append(content, k)
	}
	sort.Strings(content)
	var res struct {
		Result string `json:"result"`
	}
	body := map[string]any{"alias": map[string]any{"content": strings.Join(content, "\n")}}
	noteOwnWrite()
	if err := a.opn.Post(ctx, "/api/firewall/alias/set_item/"+uuid, body, &res); err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	if res.Result != "saved" {
		jsonErr(w, 502, "OPNsense did not save the alias (result: "+res.Result+")")
		return
	}
	if err := a.opn.Post(ctx, "/api/firewall/alias/reconfigure", nil, nil); err != nil {
		jsonErr(w, 502, "saved, but applying failed: "+err.Error())
		return
	}
	log.Printf("blocklist: %s %s (now %d entries)", map[bool]string{true: "removed", false: "added"}[req.Remove], ipS, len(content))
	writeJSON(w, map[string]any{"ok": true, "blocklisted": !req.Remove, "count": len(content)})
}

// ---------- notifications ----------

func (a *App) handleNotify(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "GET":
		cfg := a.notif.Settings()
		if cfg.TgToken != "" {
			cfg.TgToken = "••••••" // never send the token back to the browser
		}
		if cfg.DiscordURL != "" {
			cfg.DiscordURL = "••••••"
		}
		if cfg.NtfyURL != "" {
			cfg.NtfyURL = "••••••" // the topic name is what protects it
		}
		writeJSON(w, map[string]any{"settings": cfg, "titles": ruleTitles, "recent": a.st.Notifications(0, 30), "total": a.st.CountNotifications()})
	case "POST":
		var cfg NotifySettings
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&cfg); err != nil {
			jsonErr(w, 400, "bad request")
			return
		}
		if cfg.TgToken == "••••••" {
			cfg.TgToken = a.notif.Settings().TgToken
		}
		if cfg.DiscordURL == "••••••" {
			cfg.DiscordURL = a.notif.Settings().DiscordURL
		}
		if cfg.NtfyURL == "••••••" {
			cfg.NtfyURL = a.notif.Settings().NtfyURL
		}
		if err := a.notif.Save(cfg); err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	default:
		jsonErr(w, 405, "GET or POST")
	}
}

func (a *App) handleName(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		IP   string `json:"ip"`
		Name string `json:"name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		jsonErr(w, 400, "bad request")
		return
	}
	ip := net.ParseIP(req.IP)
	if ip == nil {
		jsonErr(w, 400, "invalid IP")
		return
	}
	name := strings.TrimSpace(req.Name)
	if len(name) > 64 {
		jsonErr(w, 400, "name too long")
		return
	}
	if err := a.SetName(ip.String(), name); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
