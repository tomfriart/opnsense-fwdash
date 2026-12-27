package main

// From the firewall's connection table (pf states), once a minute:
//   - DNS bypass: a LAN device that asks an outside DNS server directly
//     (port 53, DNS over TLS on 853, or DNS over HTTPS to a well-known
//     public resolver) instead of the firewall's DNS.
//   - New behaviour: a device that starts using a network (AS) or a
//     well-known service port it never used before, after a learning period.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const behaviourSchema = `
CREATE TABLE IF NOT EXISTS dev_seen(ip TEXT, kind TEXT, v TEXT, first INTEGER, label TEXT, PRIMARY KEY(ip, kind, v));
CREATE TABLE IF NOT EXISTS dns_bypass(ip TEXT, resolver TEXT, port TEXT, first INTEGER, last INTEGER, n INTEGER, redirected INTEGER, PRIMARY KEY(ip, resolver, port));
`

// learnFor is how long a device is watched before new things count as news.
const learnFor = 3 * 24 * time.Hour

// public resolvers that also answer DNS over HTTPS on port 443
var dohResolvers = map[string]string{
	"1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare", "2606:4700:4700::1111": "Cloudflare", "2606:4700:4700::1001": "Cloudflare",
	"8.8.8.8": "Google", "8.8.4.4": "Google", "2001:4860:4860::8888": "Google", "2001:4860:4860::8844": "Google",
	"9.9.9.9": "Quad9", "149.112.112.112": "Quad9", "2620:fe::fe": "Quad9", "2620:fe::9": "Quad9",
	"94.140.14.14": "AdGuard DNS", "94.140.15.15": "AdGuard DNS", "94.140.14.140": "AdGuard DNS", "94.140.14.141": "AdGuard DNS",
	"208.67.222.222": "OpenDNS", "208.67.220.220": "OpenDNS", "194.242.2.2": "Mullvad DNS",
	"45.90.28.0": "NextDNS", "45.90.30.0": "NextDNS",
}

func resolverName(ip string) string {
	if n := dohResolvers[ip]; n != "" {
		return n
	}
	if strings.HasPrefix(ip, "45.90.28.") || strings.HasPrefix(ip, "45.90.30.") {
		return "NextDNS"
	}
	return ""
}

type DNSBypass struct {
	IP         string `json:"ip"`
	Resolver   string `json:"resolver"`
	Name       string `json:"name,omitempty"` // e.g. Google
	Port       string `json:"port"`           // "53", "853 (DNS over TLS)", "443 (DNS over HTTPS)"
	First      int64  `json:"first"`
	Last       int64  `json:"last"`
	N          int64  `json:"n"`          // minutes it was seen
	Redirected bool   `json:"redirected"` // a NAT rule sends it to the firewall anyway
}

type behaviour struct {
	mu   sync.Mutex
	seen map[string]map[string]int64 // ip -> "asn:123" / "port:TCP 22" / "start" -> first seen (ms)
}

func (a *App) loadBehaviour() {
	b := &behaviour{seen: map[string]map[string]int64{}}
	if rows, err := a.st.db.Query(`SELECT ip, kind, v, first FROM dev_seen`); err == nil {
		for rows.Next() {
			var ip, k, v string
			var t int64
			rows.Scan(&ip, &k, &v, &t)
			if b.seen[ip] == nil {
				b.seen[ip] = map[string]int64{}
			}
			b.seen[ip][k+":"+v] = t
		}
		rows.Close()
	}
	a.beh = b
}

func dnsPortLabel(port string) string {
	switch port {
	case "853":
		return "853 (DNS over TLS)"
	case "443":
		return "443 (DNS over HTTPS)"
	}
	return port
}

func (a *App) pollStates(ctx context.Context) error {
	var raw json.RawMessage
	if err := a.opn.Post(ctx, "/api/diagnostics/firewall/query_states", map[string]any{"current": 1, "rowCount": 20000}, &raw); err != nil {
		return err
	}
	conns, err := ParseStates(raw)
	if err != nil {
		return err
	}
	a.mu.RLock()
	fw := a.fwIPs
	iface := map[string]string{}
	for _, l := range a.leases {
		iface[l.IP] = l.Iface
	}
	a.mu.RUnlock()
	now := time.Now().UnixMilli()
	bypass := map[[3]string]bool{} // ip, resolver, port -> redirected
	fresh := map[string][]behItem{}
	done := map[string]bool{}
	for _, c := range conns {
		src, dst := net.ParseIP(c.Src), net.ParseIP(c.Dst)
		if src == nil || dst == nil || !isPrivate(src) || isPrivate(dst) || fw[c.Src] {
			continue // only LAN devices talking to the internet
		}
		if (c.Dport == "53" || c.Dport == "853" || (c.Dport == "443" && resolverName(c.Dst) != "")) && !a.dnsExpected(c.Src, c.Dst) {
			k := [3]string{c.Src, c.Dst, c.Dport}
			bypass[k] = bypass[k] || (c.NatAddr != "" && fw[c.NatAddr])
		}
		// new behaviour: networks (AS) and well-known service ports
		var keys []behItem
		if g := a.geo.Lookup(c.Dst); g.ASN > 0 {
			org := g.Org
			if org == "" {
				org = "unknown owner"
			}
			keys = append(keys, behItem{"asn:" + strconv.Itoa(int(g.ASN)), fmt.Sprintf("%s (AS%d)", org, g.ASN), fmt.Sprintf("Network: %s (AS%d), server %s", org, g.ASN, c.Dst)})
		}
		if p, err := strconv.Atoi(c.Dport); err == nil && (p < 1024 || portNames[p] != "") {
			keys = append(keys, behItem{"port:" + c.Proto + " " + c.Dport, service(c.Proto, c.Dport), fmt.Sprintf("Service: %s to %s", service(c.Proto, c.Dport), c.Dst)})
		}
		for _, it := range keys {
			if done[c.Src+"|"+it.key] {
				continue
			}
			done[c.Src+"|"+it.key] = true
			if a.beh.note(a.st, c.Src, it.key, it.label, now) {
				fresh[c.Src] = append(fresh[c.Src], it)
			}
		}
	}
	a.saveBypass(bypass, now)
	a.reportBehaviour(fresh, iface)
	return nil
}

// note records that ip used key; true when it is news: never seen before and
// the device has been watched for the whole learning period.
func (b *behaviour) note(st *Store, ip, key, label string, now int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	m := b.seen[ip]
	if m == nil {
		m = map[string]int64{"start:": now}
		b.seen[ip] = m
		st.db.Exec(`INSERT OR IGNORE INTO dev_seen VALUES(?,?,?,?,?)`, ip, "start", "", now, "")
	}
	if _, ok := m[key]; ok {
		return false
	}
	m[key] = now
	k, v, _ := strings.Cut(key, ":")
	st.db.Exec(`INSERT OR IGNORE INTO dev_seen VALUES(?,?,?,?,?)`, ip, k, v, now, label)
	return now-m["start:"] >= learnFor.Milliseconds()
}

type behItem struct{ key, label, text string }

// reportBehaviour sends one notification per device with everything new
// this minute. Scope follows the new-country setting: IoT devices or all.
func (a *App) reportBehaviour(fresh map[string][]behItem, iface map[string]string) {
	scopeAll := a.notif.Settings().NewCountryScope == "all"
	for ip, items := range fresh {
		if !scopeAll && !strings.Contains(strings.ToUpper(iface[ip]), "IOT") {
			continue
		}
		a.mu.RLock()
		name := a.nameOf(ip)
		a.mu.RUnlock()
		if name == "" {
			name = ip
		}
		lines := []string{}
		for i, it := range items {
			if i == 5 {
				lines = append(lines, fmt.Sprintf("… and %d more", len(items)-5))
				break
			}
			lines = append(lines, it.text)
		}
		a.notif.Fire("new_behaviour", "nb:"+ip+":"+items[0].key, "New behaviour: "+name,
			fmt.Sprintf("%s (%s, %s) did something it never did before:\n%s", name, ip, iface[ip], strings.Join(lines, "\n")), false)
	}
}

func (a *App) saveBypass(found map[[3]string]bool, now int64) {
	for k, redirected := range found {
		var first int64
		a.st.db.QueryRow(`SELECT first FROM dns_bypass WHERE ip=? AND resolver=? AND port=?`, k[0], k[1], k[2]).Scan(&first)
		a.st.db.Exec(`INSERT INTO dns_bypass VALUES(?,?,?,?,?,1,?) ON CONFLICT(ip, resolver, port) DO UPDATE SET last=excluded.last, n=n+1, redirected=excluded.redirected`,
			k[0], k[1], k[2], now, now, redirected)
		if first != 0 || redirected {
			continue // known, or caught by a redirect rule anyway
		}
		a.mu.RLock()
		name := a.nameOf(k[0])
		a.mu.RUnlock()
		if name == "" {
			name = k[0]
		}
		who := k[1]
		if n := resolverName(k[1]); n != "" {
			who += " (" + n + ")"
		} else if g := a.geo.Lookup(k[1]); g.Org != "" {
			who += " (" + g.Org + ")"
		}
		a.notif.FireOnce("dns_bypass", "dnsbp:"+k[0]+"|"+k[1]+"|"+k[2], "DNS bypass: "+name,
			fmt.Sprintf("%s (%s) asks %s for DNS on port %s instead of your firewall, so your DNS filtering and logging do not see it.",
				name, k[0], who, dnsPortLabel(k[2])), false)
	}
	if len(found) > 0 {
		a.hub.Send("dnsBypass", a.dnsBypassList(""))
	}
}

// dnsBypassList gives what was seen in the last 7 days, for one device or all.
func (a *App) dnsBypassList(ip string) []DNSBypass {
	out := []DNSBypass{}
	q := `SELECT ip, resolver, port, first, last, n, redirected FROM dns_bypass WHERE last>=?`
	args := []any{time.Now().Add(-7 * 24 * time.Hour).UnixMilli()}
	if ip != "" {
		q += ` AND ip=?`
		args = append(args, ip)
	}
	rows, err := a.st.db.Query(q+` ORDER BY last DESC LIMIT 200`, args...)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var d DNSBypass
		rows.Scan(&d.IP, &d.Resolver, &d.Port, &d.First, &d.Last, &d.N, &d.Redirected)
		if a.dnsExpected(d.IP, d.Resolver) {
			continue // a DNS server, or the resolver DHCP hands out
		}
		d.Name = resolverName(d.Resolver)
		if d.Name == "" {
			d.Name = a.geo.Lookup(d.Resolver).Org
		}
		d.Port = dnsPortLabel(d.Port)
		out = append(out, d)
	}
	return out
}

// newBehaviourList gives the news of the last 7 days for one device.
func (a *App) newBehaviourList(ip string) []map[string]any {
	out := []map[string]any{}
	rows, err := a.st.db.Query(`SELECT kind, v, first, COALESCE(label,'') FROM dev_seen WHERE ip=? AND kind<>'start' AND first>=?
		AND first >= (SELECT first FROM dev_seen WHERE ip=? AND kind='start') + ? ORDER BY first DESC LIMIT 50`,
		ip, time.Now().Add(-7*24*time.Hour).UnixMilli(), ip, learnFor.Milliseconds())
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var k, v, label string
		var t int64
		rows.Scan(&k, &v, &t, &label)
		if label == "" {
			label = v
		}
		out = append(out, map[string]any{"kind": k, "label": label, "first": t})
	}
	return out
}

// behaviourSince tells when fwdash started watching a device's habits (0: not yet).
func (a *App) behaviourSince(ip string) int64 {
	if a.beh == nil {
		return 0
	}
	a.beh.mu.Lock()
	defer a.beh.mu.Unlock()
	return a.beh.seen[ip]["start:"]
}
