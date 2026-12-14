package main

// DNS servers whose lookups are expected, so they are not reported as a DNS
// bypass: the AdGuard Home servers in the settings (they ask their upstream
// resolvers themselves) and, per subnet, the resolvers DHCP hands out.

import (
	"context"
	"encoding/json"
	"net"
	"net/url"
	"strings"
)

type subnetDNS struct {
	net *net.IPNet
	dns map[string]bool
}

// ParseSubnetDNS reads the DNS servers of each Kea subnet.
func ParseSubnetDNS(b []byte) []subnetDNS {
	var r struct {
		Rows []map[string]any `json:"rows"`
	}
	json.Unmarshal(b, &r)
	var out []subnetDNS
	for _, x := range r.Rows {
		sub, _ := x["subnet"].(string)
		list, _ := x["option_data.domain_name_servers"].(string)
		_, n, err := net.ParseCIDR(strings.TrimSpace(sub))
		if err != nil || list == "" {
			continue
		}
		s := subnetDNS{net: n, dns: map[string]bool{}}
		for _, d := range strings.Split(list, ",") {
			if d = strings.TrimSpace(d); d != "" {
				s.dns[d] = true
			}
		}
		out = append(out, s)
	}
	return out
}

// adguardIPs gives the addresses of the AdGuard servers in the settings,
// leaving out the firewall (its lookups are not in the device list anyway).
func adguardIPs(ags []*agServer, fw map[string]bool) map[string]bool {
	out := map[string]bool{}
	for _, s := range ags {
		u, err := url.Parse(s.c.base)
		if err != nil || u.Hostname() == "" {
			continue
		}
		ips := []string{u.Hostname()}
		if net.ParseIP(u.Hostname()) == nil {
			ips, _ = net.DefaultResolver.LookupHost(context.Background(), u.Hostname())
		}
		for _, ip := range ips {
			if !fw[ip] {
				out[ip] = true
			}
		}
	}
	return out
}

// dnsExpected: src asking resolver is not a bypass.
func (a *App) dnsExpected(src, resolver string) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.dnsServers[src] {
		return true
	}
	ip := net.ParseIP(src)
	for _, s := range a.subnetDNS {
		if s.dns[resolver] && ip != nil && s.net.Contains(ip) {
			return true
		}
	}
	return false
}

// knownDNS refreshes both lists; it runs with the interface-health poll.
func (a *App) knownDNS(subnets []byte) {
	a.mu.RLock()
	fw := a.fwIPs
	a.mu.RUnlock()
	ag := adguardIPs(a.ags, fw)
	sd := ParseSubnetDNS(subnets)
	a.mu.Lock()
	a.dnsServers = ag
	if len(sd) > 0 {
		a.subnetDNS = sd
	}
	a.mu.Unlock()
}
