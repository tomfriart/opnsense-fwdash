package main

// The details of one IP address.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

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
		SELECT MIN(ts), MAX(ts) FROM alerts WHERE src=? OR dst=? OR real_src=?)`, ipS, ipS, ipS, ipS, ipS).Scan(&first, &last)
	out["firstSeen"], out["lastSeen"] = first.Int64, last.Int64

	var blocks, passes, threats int64
	db.QueryRowContext(ctx, `SELECT COALESCE(SUM(action='block'),0), COALESCE(SUM(action='pass'),0) FROM (
		SELECT action FROM fw WHERE src=? AND ts>=? UNION ALL SELECT action FROM fw WHERE dst=? AND ts>=?)`, ipS, day, ipS, day).Scan(&blocks, &passes)
	db.QueryRowContext(ctx, `SELECT COUNT(*) FROM alerts WHERE (src=? OR dst=? OR real_src=?) AND ts>=?`, ipS, ipS, ipS, day).Scan(&threats)
	out["blocks24h"], out["passes24h"], out["threats24h"] = blocks, passes, threats
	// a sender behind our own proxy: its traffic comes from the proxy's address
	var proxy string
	db.QueryRowContext(ctx, `SELECT src FROM alerts WHERE real_src=? ORDER BY ts DESC LIMIT 1`, ipS).Scan(&proxy)
	if proxy != "" {
		out["viaProxy"] = a.proxyVia(proxy)
	}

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
	for _, al := range a.queryAlerts(ctx, `WHERE src=? OR dst=? OR real_src=? ORDER BY ts DESC LIMIT 20`, ipS, ipS, ipS) {
		txt := al.Sig + " (" + al.Sev + ")"
		if al.Real == ipS {
			txt += " via " + al.Via
		}
		events = append(events, evt{al.TS, "THREAT", txt})
	}
	sort.Slice(events, func(i, j int) bool { return events[i].TS > events[j].TS })
	if len(events) > 40 {
		events = events[:40]
	}
	out["events"] = events

	list, err := a.blocklist(ctx)
	switch {
	case errors.Is(err, errNoBlocklist):
		out["blocklistMissing"] = true // not set up: the page explains how
	case err != nil:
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
