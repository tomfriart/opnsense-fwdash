package main

// The text of the "high-severity threat" notification: what Suricata saw,
// whether it was stopped, where it came from (a tunnel, a LAN device or a
// country and network owner; behind our own proxy the real sender from
// X-Forwarded-For), which device and service it targeted, and what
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
	if label, tunnel, ok := a.localNet(p); ok {
		if tunnel {
			return s + " via " + label, true
		}
		return s + " on " + label, false
	}
	return s + " (local network)", false
}

// alertIface names the interface of an alert from its addresses, the
// source's network first: Suricata in Divert (IPS) mode does not say.
func (a *App) alertIface(src, dst string) string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, s := range []string{src, dst} {
		if p := net.ParseIP(s); p != nil {
			for _, n := range a.ifnets {
				if n.net.Contains(p) {
					return n.name
				}
			}
		}
	}
	return ""
}

// localNet names the network of a private address: "VPSTunnel (wg3)" with
// tunnel=true for a WireGuard or VPN tunnel, "LAN" for a local network.
func (a *App) localNet(p net.IP) (label string, tunnel, ok bool) {
	a.mu.RLock()
	nets := a.ifnets
	a.mu.RUnlock()
	for _, n := range nets {
		if n.net.Contains(p) {
			switch {
			case strings.HasPrefix(n.device, "wg"):
				return n.name + " (" + n.device + ")", true, true
			case strings.HasPrefix(n.device, "ovpn"), strings.HasPrefix(n.device, "tun"):
				return n.name + " (VPN)", true, true
			}
			return n.name, false, true
		}
	}
	return "", false, false
}

// trustedProxy tells whether an alert's source may name the real sender in
// its X-Forwarded-For header: an address in TRUSTED_PROXIES or, when that is
// not set, any address on a WireGuard or OpenVPN tunnel (a VPS that forwards
// to you). Any other device could put any address in that header.
func (a *App) trustedProxy(src string) bool {
	p := net.ParseIP(src)
	if p == nil {
		return false
	}
	if len(a.proxies) > 0 {
		for _, n := range a.proxies {
			if n.Contains(p) {
				return true
			}
		}
		return false
	}
	_, tunnel, ok := a.localNet(p)
	return ok && tunnel
}

// parseNets reads a list of addresses and networks ("10.99.0.2, 192.168.1.0/24").
func parseNets(s string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		if !strings.Contains(f, "/") {
			ip := net.ParseIP(f)
			if ip == nil {
				return nil, fmt.Errorf("%q is not an address or network", f)
			}
			bits := 128
			if ip.To4() != nil {
				ip, bits = ip.To4(), 32
			}
			out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		_, n, err := net.ParseCIDR(f)
		if err != nil {
			return nil, fmt.Errorf("%q is not an address or network", f)
		}
		out = append(out, n)
	}
	return out, nil
}

// proxyVia names how a real sender's traffic came in, from the proxy's
// address: its tunnel ("VPSTunnel (wg3)"), else the proxy's name or address.
func (a *App) proxyVia(proxy string) string {
	if p := net.ParseIP(proxy); p != nil {
		if label, tunnel, ok := a.localNet(p); ok && tunnel {
			return label
		}
	}
	a.mu.RLock()
	name := a.nameOf(proxy)
	a.mu.RUnlock()
	if name != "" {
		return name
	}
	return proxy
}

func (a *App) addVia(list []Alert) {
	for i := range list {
		if list[i].Real != "" {
			list[i].Via = a.proxyVia(list[i].Src)
		}
	}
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
	col, who, what := "src", al.Src, "source"
	switch {
	case al.Real != "":
		// the sender as our proxy reported it, then the way it came in
		sender, _ := a.whereFrom(al.Real)
		if label, tun, _ := a.localNet(net.ParseIP(al.Src)); tun {
			from = sender + " via " + label
		} else {
			from = sender + ", forwarded by " + from
		}
		col, who, what = "real_src", al.Real, "sender"
	case tunnel:
		from += ", real sender hidden"
	}
	lines = append(lines, "From "+from)
	var n int64
	a.st.db.QueryRow(`SELECT COUNT(*) FROM alerts WHERE `+col+`=? AND ts>=?`, who, time.Now().Add(-time.Hour).UnixMilli()).Scan(&n)
	if n > 1 {
		lines = append(lines, fmt.Sprintf("%d alerts from this %s in the last hour", n, what))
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
