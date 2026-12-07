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
				return s + " on " + n.name + " (WireGuard tunnel " + n.device + ")", true
			}
			if strings.HasPrefix(n.device, "ovpn") || strings.HasPrefix(n.device, "tun") {
				return s + " on " + n.name + " (VPN)", true
			}
			return s + " on " + n.name, false
		}
	}
	return s + " (local network)", false
}

var cveRe = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

func (a *App) describeThreat(al Alert) (title, body string) {
	var b strings.Builder
	b.WriteString(al.Sig + "\n")
	switch strings.ToLower(al.Action) {
	case "blocked", "drop", "dropped":
		b.WriteString("Action: BLOCKED by Suricata.\n")
	default:
		b.WriteString("Action: NOT blocked. Suricata only logged it (detection mode), the traffic went through.\n")
	}
	from, tunnel := a.whereFrom(al.Src)
	b.WriteString("From: " + from + "\n")
	if tunnel {
		b.WriteString("  It came in through the tunnel: the real sender is on the other side (for example a reverse proxy on a VPS), so its own address is not visible here.\n")
	}
	to, _ := a.whereFrom(al.Dst)
	svc := service(al.Proto, fmt.Sprint(al.Dport))
	b.WriteString("To: " + to + ", " + svc + "\n")
	a.mu.RLock()
	for _, e := range a.more.Exposure {
		if e.Enabled && e.Target == al.Dst && (e.TPort == fmt.Sprint(al.Dport) || (e.TPort == "" && e.Port == fmt.Sprint(al.Dport))) {
			b.WriteString(fmt.Sprintf("  Published by a port forward on %s (port %s)%s.\n", e.Iface, e.Port, map[bool]string{true: ": " + e.Desc, false: ""}[e.Desc != ""]))
			break
		}
	}
	a.mu.RUnlock()
	kind := al.Class
	if kind == "" {
		kind = "unknown type"
	}
	b.WriteString(fmt.Sprintf("Type: %s · signature %d · interface %s\n", kind, al.SID, al.Iface))
	// what the same source did in the last hour
	if rows, err := a.st.db.Query(`SELECT sig, COUNT(*) n FROM alerts WHERE src=? AND ts>=? GROUP BY sig ORDER BY n DESC LIMIT 4`,
		al.Src, time.Now().Add(-time.Hour).UnixMilli()); err == nil {
		var parts []string
		var total int64
		for rows.Next() {
			var sig string
			var n int64
			rows.Scan(&sig, &n)
			total += n
			parts = append(parts, fmt.Sprintf("%d× %s", n, sig))
		}
		rows.Close()
		if total > 1 {
			b.WriteString(fmt.Sprintf("Same source, last hour: %s\n", strings.Join(parts, "; ")))
		}
	}
	if c := cveRe.FindString(al.Sig); c != "" {
		b.WriteString("About " + c + ": https://www.cve.org/CVERecord?id=" + c + "\n")
	}
	target := al.Dst
	a.mu.RLock()
	if n := a.nameOf(al.Dst); n != "" {
		target = n
	}
	a.mu.RUnlock()
	return fmt.Sprintf("High-severity threat → %s, %s", target, svc), strings.TrimSpace(b.String())
}

// testThreat sends the newest real high-severity alert of the last 7 days
// again, marked TEST, so the format can be checked; else a made-up sample.
func (a *App) testThreat(ctx context.Context) string {
	list := a.queryAlerts(ctx, `WHERE sev='High' AND ts>=? ORDER BY ts DESC LIMIT 1`, time.Now().Add(-7*24*time.Hour).UnixMilli())
	if len(list) == 0 {
		return a.notif.TestThreat()
	}
	title, body := a.describeThreat(list[0])
	body += "\n(TEST: a copy of the alert from " + time.UnixMilli(list[0].TS).Format("2 Jan 15:04") + ", sent again on request.)"
	return a.notif.deliver(a.notif.Settings(), "[TEST] "+title, body, true)
}
