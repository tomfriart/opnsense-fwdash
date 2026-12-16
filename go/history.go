package main

// History views (1 hour to 1 year) from the stored data.

import (
	"context"
	"database/sql"
	"log"
	"net"
	"net/http"
	"sort"
	"time"
)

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
		"cliSer":    `SELECT (ts/?)*? t, ip, SUM(down), SUM(up), SUM(COALESCE(ndown, down)), SUM(COALESCE(nup, up)) FROM clients WHERE ts>=? GROUP BY t, ip`,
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
			"cliSer":    `SELECT (ts/?)*? t, ip, SUM(down), SUM(up), SUM(COALESCE(ndown, down)), SUM(COALESCE(nup, up)) FROM clients_h WHERE ts>=? GROUP BY t, ip`,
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
	srcs := top(Q["topSrc"], daySince)
	for i := range srcs {
		srcs[i].Sub = sourceCC(srcs[i].Label, srcs[i].Sub) // the stored country is the remote side's
	}
	out["topSources"] = srcs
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
			var t, d, u, nd, nu int64
			var ip string
			rows.Scan(&t, &ip, &d, &u, &nd, &nu)
			if !isTop[ip] {
				ip = "other"
			}
			s := series[t]
			if s == nil {
				s = &ClientSample{TS: t, Down: map[string]int64{}, Up: map[string]int64{}, NetDown: map[string]int64{}, NetUp: map[string]int64{}}
				series[t] = s
			}
			s.Down[ip] += d * 8 / bucket
			s.Up[ip] += u * 8 / bucket
			s.NetDown[ip] += nd * 8 / bucket
			s.NetUp[ip] += nu * 8 / bucket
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
	var total int64 // the panel shows the newest 500: say how many there are
	db.QueryRowContext(ctx, `SELECT COUNT(*) FROM fw WHERE ts>=?`, since).Scan(&total)
	out["fwTotal"] = total
	out["keepDays"] = a.st.keepDays()
	ts := a.threatSet(ctx, since, long)
	out["alerts"], out["alertCounts"] = ts.Alerts, ts.Counts
	writeJSON(w, out)
}

func (a *App) queryAlerts(ctx context.Context, where string, args ...any) []Alert {
	out := []Alert{}
	rows, err := a.st.db.QueryContext(ctx, `SELECT ts, sid, sig, sev, class, proto, src, sport, dst, dport, cc, action, iface, real_src FROM alerts `+where, args...)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var x Alert
		rows.Scan(&x.TS, &x.SID, &x.Sig, &x.Sev, &x.Class, &x.Proto, &x.Src, &x.Sport, &x.Dst, &x.Dport, &x.CC, &x.Action, &x.Iface, &x.Real)
		out = append(out, x)
	}
	a.addVia(out)
	// oldest first, like the live feed
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// sourceCC is the country to show for a blocked source: the stored one is
// the remote side's, so a LAN device blocked on its way out shows "LAN".
func sourceCC(ip, cc string) string {
	if p := net.ParseIP(ip); p != nil && isPrivate(p) {
		return "LAN"
	}
	return cc
}
