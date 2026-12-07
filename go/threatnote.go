package main

// The text of the "high-severity threat" notification: what Suricata saw,
// whether it was stopped, where it came from (a tunnel, a LAN device or a
// country and network owner), which device and service it targeted, and what
// else the same source did in the last hour.

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"
)

type ifNet struct {
	name, device string
	net          *net.IPNet
}

// whereFrom describes an address: "VPSTunnel (WireGuard wg3)", "nas1 on LAN",
// "Germany (DE), Hetzner Online GmbH (AS24940)".
func (a *App) whereFrom(ip string) (text string, tunnel bool) {
	p := net.ParseIP(ip)
	if p == nil {
		return ip, false
	}
	a.mu.RLock()
	name := a.nameOf(ip)
	fw := a.fwIPs[ip]
	nets := a.ifnets
	a.mu.RUnlock()
	if fw {
		return ip + " (this firewall)", false
	}
	if !isPrivate(p) {
		g := a.geo.Lookup(ip)
		s := ip
		if name != "" {
			s += " · " + name
		}
		if g.CC != "" {
			s += " · " + countryName(g.CC)
		}
		if g.Org != "" {
			s += fmt.Sprintf(" · %s (AS%d)", g.Org, g.ASN)
		}
		return s, false
	}
	s := ip
	if name != "" {
		s = name + " (" + ip + ")"
	}
	for _, n := range nets {
		if n.net.Contains(p) {
			if strings.HasPrefix(n.device, "wg") {
				return s + " via " + n.name + " (" + n.device + ")", true
			}
			if strings.HasPrefix(n.device, "ovpn") || strings.HasPrefix(n.device, "tun") {
				return s + " via " + n.name + " (VPN)", true
			}
			return s + " on " + n.name, false
		}
	}
	return s + " (local network)", false
}

var cveRe = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

func (a *App) describeThreat(al Alert) (title, body string) {
	action := "not blocked"
	switch strings.ToLower(al.Action) {
	case "blocked", "drop", "dropped":
		action = "blocked"
	}
	target := al.Dst
	a.mu.RLock()
	if n := a.nameOf(al.Dst); n != "" {
		target = n
	}
	a.mu.RUnlock()
	title = fmt.Sprintf("Threat → %s %s · %s", target, service(al.Proto, fmt.Sprint(al.Dport)), action)

	lines := []string{al.Sig}
	from, tunnel := a.whereFrom(al.Src)
	if tunnel {
		from += ", real sender hidden"
	}
	lines = append(lines, "From "+from)
	var n int64
	a.st.db.QueryRow(`SELECT COUNT(*) FROM alerts WHERE src=? AND ts>=?`, al.Src, time.Now().Add(-time.Hour).UnixMilli()).Scan(&n)
	if n > 1 {
		lines = append(lines, fmt.Sprintf("%d alerts from this source in the last hour", n))
	}
	if c := cveRe.FindString(al.Sig); c != "" {
		lines = append(lines, "https://www.cve.org/CVERecord?id="+c)
	}
	return title, strings.Join(lines, "\n")
}

// testThreat sends the newest real high-severity alert of the last 7 days
// again, marked TEST, so the format can be checked; else a made-up sample.
func (a *App) testThreat(ctx context.Context) string {
	list := a.queryAlerts(ctx, `WHERE sev='High' AND ts>=? ORDER BY ts DESC LIMIT 1`, time.Now().Add(-7*24*time.Hour).UnixMilli())
	if len(list) == 0 {
		return a.notif.TestThreat()
	}
	title, body := a.describeThreat(list[0])
	body += "\n(test: alert of " + time.UnixMilli(list[0].TS).Format("2 Jan 15:04") + ")"
	return a.notif.deliver(a.notif.Settings(), "[TEST] "+title, body, true)
}
