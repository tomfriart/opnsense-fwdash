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
	since := now.Add(-dur).UnixMilli() / (bucket * 1000) * (bucket * 1000) // whole steps
	db := a.st.db
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	out := map[string]any{"range": q.Get("range"), "from": since, "to": now.UnixMilli(), "bucket": bucket}
	// past a few hours everything comes from the totals per hour (longhist.go):
	// a busy firewall logs millions of lines a day
	hourly, long := dur > rawSpan, isLongRange(q.Get("range"))
	step := bucket // of the graphs per device and of blocked and allowed
	// GROUP BY +src: without the plus SQLite walks through the whole log by address
	Q := map[string]string{
		"kpiFw":     `SELECT COALESCE(SUM(action='block'),0), COALESCE(SUM(action='pass'),0) FROM fw WHERE ts>=?`,
		"kpiAlerts": `SELECT COALESCE(SUM(sev<>'Low'),0), COALESCE(SUM(sev='High'),0) FROM alerts WHERE ts>=?`,
		"topSrc":    `SELECT src, MAX(cc), COUNT(*) n FROM fw WHERE ts>=? AND action='block' GROUP BY +src ORDER BY n DESC LIMIT 10`,
		"topPorts":  `SELECT CAST(dport AS TEXT), MAX(proto), COUNT(*) n FROM fw WHERE ts>=? AND action='block' AND dport>0 GROUP BY dport ORDER BY n DESC LIMIT 10`,
		"topRules":  `SELECT rule, MAX(iface), COUNT(*) n FROM fw WHERE ts>=? AND action='block' GROUP BY rule ORDER BY n DESC LIMIT 10`,
		"ccBlocks":  `SELECT cc, COUNT(*) FROM fw WHERE ts>=? AND action='block' AND cc<>'' AND cc<>'LAN' GROUP BY cc`,
		"ccBytes":   `SELECT cc, SUM(bytes) FROM countries WHERE ts>=? GROUP BY cc`,
		"traffic":   `SELECT (ts/?)*? t, iface, SUM(bin), SUM(bout) FROM traffic WHERE ts>=? GROUP BY t, iface ORDER BY t`,
		"cliTop":    `SELECT ip FROM clients WHERE ts>=? GROUP BY ip ORDER BY SUM(down+up) DESC LIMIT 8`,
		"cliSer":    `SELECT (ts/?)*? t, ip, SUM(down), SUM(up), SUM(COALESCE(ndown, down)), SUM(COALESCE(nup, up)) FROM clients WHERE ts>=? GROUP BY t, ip`,
		"fwTotal":   `SELECT COUNT(*) FROM fw WHERE ts>=?`,
	}
	hour, listSince := since, since // the totals start at a whole hour
	if hourly {
		step = max(bucket, 3600)
		hour = since / hourMS * hourMS
		addrs, ports, from := a.st.lists(since, "src")
		listSince = from
		Q["kpiFw"] = `SELECT COALESCE(SUM(CASE WHEN action='block' THEN n END),0), COALESCE(SUM(CASE WHEN action='pass' THEN n END),0) FROM fw_h WHERE ts>=?`
		Q["topSrc"] = `SELECT ip, MAX(cc), SUM(n) t FROM ` + addrs + ` WHERE ts>=? GROUP BY ip ORDER BY t DESC LIMIT 10`
		Q["topPorts"] = `SELECT CAST(dport AS TEXT), MAX(proto), SUM(n) t FROM ` + ports + ` WHERE ts>=? GROUP BY dport ORDER BY t DESC LIMIT 10`
		Q["topRules"] = `SELECT rule, '', SUM(n) t FROM fw_h WHERE ts>=? AND action='block' GROUP BY rule ORDER BY t DESC LIMIT 10`
		Q["ccBlocks"] = `SELECT cc, SUM(n) FROM fw_h WHERE ts>=? AND action='block' AND cc<>'' AND cc<>'LAN' GROUP BY cc`
		Q["ccBytes"] = `SELECT cc, SUM(bytes) FROM countries_h WHERE ts>=? GROUP BY cc`
		Q["cliTop"] = `SELECT ip FROM clients_h WHERE ts>=? GROUP BY ip ORDER BY SUM(down+up) DESC LIMIT 8`
		Q["cliSer"] = `SELECT (ts/?)*? t, ip, SUM(down), SUM(up), SUM(COALESCE(ndown, down)), SUM(COALESCE(nup, up)) FROM clients_h WHERE ts>=? GROUP BY t, ip`
		Q["fwTotal"] = `SELECT COALESCE(SUM(n),0) FROM fw_h WHERE ts>=?`
	}
	if bucket >= 3600 {
		Q["traffic"] = `SELECT (ts/?)*? t, iface, SUM(bin), SUM(bout) FROM traffic_h WHERE ts>=? GROUP BY t, iface ORDER BY t`
		Q["kpiAlerts"] = `SELECT COALESCE(SUM(CASE WHEN sev<>'Low' THEN n END),0), COALESCE(SUM(CASE WHEN sev='High' THEN n END),0) FROM alerts_h WHERE ts>=?`
	}
	if long {
		out["longFrom"] = a.st.longFrom(ctx)
	}
	out["step"] = step

	var blocks, passes, threats, high int64
	db.QueryRowContext(ctx, Q["kpiFw"], hour).Scan(&blocks, &passes)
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
	srcs := top(Q["topSrc"], listSince)
	for i := range srcs {
		srcs[i].Sub = sourceCC(srcs[i].Label, srcs[i].Sub) // the stored country is the remote side's
	}
	out["topSources"] = srcs
	out["topPorts"] = top(Q["topPorts"], listSince)
	out["topRules"] = top(Q["topRules"], hour)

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
	if rows, err := db.QueryContext(ctx, Q["ccBlocks"], hour); err == nil {
		for rows.Next() {
			var cc string
			var n int64
			rows.Scan(&cc, &n)
			get(cc).Blocks = n
		}
		rows.Close()
	}
	if rows, err := db.QueryContext(ctx, Q["ccBytes"], hour); err == nil {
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
	out["points"] = a.blockPoints(ctx, since, hourly)

	out["counts"] = a.historyCounts(ctx, hour, step, now, hourly)

	bms := bucket * 1000
	// the seconds measured in a step: the last one is still running
	minute, rolled := now.UnixMilli()/60000*60000, a.st.rolledUntil(now)
	covered := func(t, step int64) int64 {
		end := minute
		if step >= 3600 {
			end = rolled
		}
		return min(step, max(60, (end-t)/1000))
	}
	// interface traffic, bits/s per bucket
	traffic := map[string][]TrafficSample{}
	if rows, err := db.QueryContext(ctx, Q["traffic"], bms, bms, since); err == nil {
		for rows.Next() {
			var t, in, o int64
			var iface string
			rows.Scan(&t, &iface, &in, &o)
			sec := covered(t, bucket)
			traffic[iface] = append(traffic[iface], TrafficSample{TS: t, In: in * 8 / sec, Out: o * 8 / sec})
		}
		rows.Close()
	}
	out["traffic"] = traffic

	// clients: top 8 by volume, each as a series
	var topIPs []string
	if rows, err := db.QueryContext(ctx, Q["cliTop"], hour); err == nil {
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
	if rows, err := db.QueryContext(ctx, Q["cliSer"], step*1000, step*1000, hour); err == nil {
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
			s.Down[ip] += d * 8 / covered(t, step)
			s.Up[ip] += u * 8 / covered(t, step)
			s.NetDown[ip] += nd * 8 / covered(t, step)
			s.NetUp[ip] += nu * 8 / covered(t, step)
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
	db.QueryRowContext(ctx, Q["fwTotal"], max(hour, now.Add(-a.st.retention).UnixMilli())).Scan(&total)
	out["fwTotal"] = total
	out["keepDays"] = a.st.keepDays()
	ts := a.threatSet(ctx, since, bucket >= 3600)
	out["alerts"], out["alertCounts"] = ts.Alerts, ts.Counts
	if bucket >= 3600 { // counted from the totals per hour
		out["alertsGone"] = a.goneAlerts(ctx, since, now.UnixMilli())
	}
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
