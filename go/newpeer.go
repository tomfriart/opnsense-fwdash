package main

// Details for the "new country" notification: which server, who runs it,
// and which service (protocol and port) the device used.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var portNames = map[int]string{
	21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 123: "NTP",
	143: "IMAP", 161: "SNMP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "mail submission", 853: "DNS over TLS",
	993: "IMAPS", 995: "POP3S", 1194: "OpenVPN", 1433: "MSSQL", 1723: "PPTP", 1883: "MQTT", 1900: "SSDP",
	2222: "SSH alt", 3306: "MySQL", 3389: "RDP", 3478: "STUN", 5060: "SIP", 5222: "XMPP", 5223: "Apple push",
	5228: "Google push", 5432: "Postgres", 5900: "VNC", 6379: "Redis", 8080: "HTTP alt", 8443: "HTTPS alt",
	8883: "MQTT over TLS", 9200: "Elastic", 11211: "memcached", 27017: "MongoDB", 51820: "WireGuard",
}

// service turns "tcp", "443" into "TCP 443 (HTTPS)".
func service(proto, port string) string {
	s := strings.ToUpper(proto)
	if port == "" || port == "0" {
		return s
	}
	s += " " + port
	if n, err := strconv.Atoi(port); err == nil && portNames[n] != "" {
		s += " (" + portNames[n] + ")"
	}
	return s
}

var (
	ccNamesOnce sync.Once
	ccNames     map[string]string
)

// countryName gives "Germany" for "DE", from the map's own country list.
func countryName(cc string) string {
	ccNamesOnce.Do(func() {
		ccNames = map[string]string{}
		b, err := os.ReadFile(filepath.Join(env("STATIC_DIR", "/static"), "geo", "iso.json"))
		if err != nil {
			return
		}
		var m map[string][2]string // numeric id -> [code, name]
		if json.Unmarshal(b, &m) == nil {
			for _, v := range m {
				ccNames[v[0]] = v[1]
			}
		}
	})
	if n := ccNames[cc]; n != "" {
		return n + " (" + cc + ")"
	}
	return cc
}

// peerServices lists the protocols/ports the client uses towards remote right
// now, from the firewall's connection table.
func (a *App) peerServices(ctx context.Context, client, remote string) []string {
	var raw json.RawMessage
	if err := a.opn.Post(ctx, "/api/diagnostics/firewall/query_states", map[string]any{"current": 1, "rowCount": 200, "searchPhrase": remote}, &raw); err != nil {
		return nil
	}
	conns, err := ParseStates(raw)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, c := range conns {
		var s string
		switch {
		case c.Src == client && c.Dst == remote:
			s = service(c.Proto, c.Dport)
		case c.Src == remote && c.Dst == client: // the server opened it (rare)
			s = service(c.Proto, c.Sport) + " from the server"
		default:
			continue
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	if len(out) > 4 {
		out = append(out[:4], "…")
	}
	return out
}

// describeNewPeer builds the notification text for a device that talked to
// a country for the first time through the server p.
func (a *App) describeNewPeer(t Talker, name string, p Peer, wait time.Duration) string {
	// names are looked up in the background: give them a moment
	for i := 0; i < 3 && p.Domain == "" && p.Host == "" && wait > 0; i++ {
		time.Sleep(wait)
		p.Domain = a.domains.lookup(t.IP, p.Addr)
		if p.Domain == "" {
			p.Host = a.hosts.get(p.Addr)
		}
	}
	server := p.Addr
	switch {
	case p.Domain != "":
		server += " · " + p.Domain
	case p.Host != "":
		server += " · " + p.Host + " (reverse DNS)"
	}
	g := a.geo.Lookup(p.Addr)
	owner := g.Org
	if owner == "" {
		owner = "unknown"
	}
	if g.ASN > 0 {
		owner += fmt.Sprintf(" (AS%d)", g.ASN)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	svc := a.peerServices(ctx, t.IP, p.Addr)
	cancel()
	svcText := "connection already closed"
	if len(svc) > 0 {
		svcText = strings.Join(svc, ", ")
	}
	return fmt.Sprintf("%s (%s, %s) talked to a server in %s for the first time.\nServer: %s\nOwner: %s\nService: %s",
		name, t.IP, t.Iface, countryName(p.CC), server, owner, svcText)
}
