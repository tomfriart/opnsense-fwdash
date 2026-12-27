package main

// "Why is this blocked?": follows one connection through everything that could stop it:
// the DNS filter, the port forwards and the rules of OPNsense. It only reads. The rules
// themselves are worked out in whyrules.go.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Alias is a list on OPNsense, as far as this check needs it.
type Alias struct{ Name, Type, Content string }

func ParseAliases(b []byte) (map[string]Alias, error) {
	rows, s, err := ruleRows(b)
	if err != nil {
		return nil, err
	}
	out := map[string]Alias{}
	for _, x := range rows {
		if s(x, "enabled") != "0" {
			out[s(x, "name")] = Alias{s(x, "name"), s(x, "type"), s(x, "content")}
		}
	}
	return out, nil
}

// whyStep is one line of the answer. State: ok, block, maybe or info.
type whyStep struct {
	What  string `json:"what"`
	State string `json:"state"`
	Text  string `json:"text"`
}

type whyEnd struct {
	Host string `json:"host,omitempty"` // the name that was typed
	IP   string `json:"ip"`
	Name string `json:"name"`
	Net  string `json:"net"` // the network it is on, "" = the internet
	CC   string `json:"cc"`
}

// Why is the answer. Verdict: blocked, allowed, partly (some addresses of a name),
// sink (answered by the sinkhole), direct (does not pass the firewall) or unsure.
type Why struct {
	Verdict string    `json:"verdict"`
	Title   string    `json:"title"`
	Src     whyEnd    `json:"src"`
	Dst     whyEnd    `json:"dst"`
	Port    int       `json:"port"`
	Proto   string    `json:"proto"`
	Steps   []whyStep `json:"steps"`
	Log     []FwEvent `json:"log"`
}

func (y *Why) step(what, state, format string, x ...any) {
	y.Steps = append(y.Steps, whyStep{what, state, fmt.Sprintf(format, x...)})
}

const whyAddrs = 4 // of a name with many addresses, so many are checked

var whyLookup = func(ctx context.Context, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip4", host)
}

// whyFind turns what was typed into addresses: an address, the name of a device, or a
// name on the internet.
func (a *App) whyFind(ctx context.Context, s string) (host string, ips []net.IP, err error) {
	s = strings.TrimSpace(s)
	if ip := net.ParseIP(s); ip != nil {
		if ip.To4() == nil {
			return "", nil, errors.New("this check works with IPv4 addresses only")
		}
		return "", []net.IP{ip}, nil
	}
	if ip := a.addrOfName(s); ip != nil {
		return "", []net.IP{ip}, nil
	}
	if u, err := url.Parse(s); err == nil && u.Host != "" { // a pasted link
		s = u.Hostname()
	}
	d, err := parseSinkDest(s)
	if err != nil || !isDomainDest(d) {
		return "", nil, fmt.Errorf("%q is not a device fwdash knows, an IPv4 address or a name on the internet", clip(s, 80))
	}
	return d, nil, nil
}

func (a *App) addrOfName(s string) net.IP {
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, l := range a.leases { // devices that are there now first
		if l.Hostname != "" && strings.EqualFold(l.Hostname, s) {
			return net.ParseIP(l.IP).To4()
		}
	}
	for _, m := range []map[string]string{a.custom, a.names} {
		var hits []string
		for ip, n := range m {
			if p := net.ParseIP(ip); strings.EqualFold(n, s) && p.To4() != nil {
				hits = append(hits, ip)
			}
		}
		if len(hits) > 0 {
			sort.Strings(hits)
			return net.ParseIP(hits[0]).To4()
		}
	}
	return nil
}

// ---------- the DNS filter ----------

type agVerdict struct {
	server, reason, rule string
	blocked, off, gone   bool
	ips                  []net.IP
}

func parseCheckHost(b []byte) (v agVerdict, err error) {
	var r struct {
		Reason  string `json:"reason"`
		Service string `json:"service_name"`
		Rules   []struct {
			Text string `json:"text"`
		} `json:"rules"`
		IPs []string `json:"ip_addrs"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return v, err
	}
	v.reason = r.Reason
	v.blocked = strings.HasPrefix(r.Reason, "Filtered") && r.Reason != "FilteredSafeSearch"
	if len(r.Rules) > 0 {
		v.rule = clip(r.Rules[0].Text, 120)
	}
	if r.Service != "" {
		v.rule = "the blocked service " + r.Service
	}
	for _, s := range r.IPs {
		if ip := net.ParseIP(s); ip != nil && ip.To4() != nil {
			v.ips = append(v.ips, ip)
		}
	}
	return v, nil
}

func (a *App) askAdGuard(ctx context.Context, host, client string) []agVerdict {
	out := make([]agVerdict, len(a.ags))
	var wg sync.WaitGroup
	for i, s := range a.ags {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q := url.Values{"name": {host}, "client": {client}}
			var raw json.RawMessage
			var st struct {
				On *bool `json:"protection_enabled"`
			}
			v := agVerdict{gone: true}
			if s.c.Get(ctx, "/control/filtering/check_host?"+q.Encode(), &raw) == nil {
				if x, err := parseCheckHost(raw); err == nil {
					v = x
				}
				if s.c.Get(ctx, "/control/status", &st) == nil && st.On != nil && !*st.On {
					v.off, v.blocked = true, false
				}
			}
			v.server = s.link
			out[i] = v
		}()
	}
	wg.Wait()
	return out
}

// whyDNS follows the DNS filter. It says whether the name is stopped there, and gives the
// addresses when the filter hands out its own.
func (a *App) whyDNS(ctx context.Context, y *Why, host, src string) (stopped bool, own []net.IP) {
	list := a.askAdGuard(ctx, host, src)
	blocks, answers := 0, 0
	for _, v := range list {
		switch {
		case v.gone:
			y.step("DNS filter", "maybe", "%s does not answer, so it could not be asked.", v.server)
			continue
		case v.off:
			y.step("DNS filter", "ok", "%s has its protection switched off.", v.server)
		case v.blocked:
			blocks++
			why := v.rule
			if why == "" {
				why = v.reason
			}
			y.step("DNS filter", "block", "%s blocks %s: %s", v.server, host, why)
		case strings.HasPrefix(v.reason, "Rewrite") && len(v.ips) > 0:
			own = append(own, v.ips...)
			y.step("DNS filter", "ok", "%s has its own answer for %s: %s.", v.server, host, v.ips[0])
		default:
			y.step("DNS filter", "ok", "%s lets %s through.", v.server, host)
		}
		answers++
	}
	if blocks > 0 {
		if l := a.dnsBypassList(src); len(l) > 0 {
			y.step("DNS filter", "maybe", "This device also asks %s, past the DNS filter. That answer can still work.", l[0].Resolver)
			return false, own
		}
		if blocks < answers {
			y.step("DNS filter", "maybe", "Your DNS servers do not agree: it works or not depending on which one the device asks.")
			return false, own
		}
	}
	return blocks > 0, own
}

// ---------- the firewall ----------

// whyRules is what OPNsense has set up, read when asked.
type whyRules struct {
	pfNet
	rules, forwards []pfRule
}

func (a *App) loadWhy(ctx context.Context) (*whyRules, error) {
	paths := []string{"/api/firewall/filter/search_rule", "/api/firewall/d_nat/search_rule", "/api/firewall/alias/search_item", "/api/firewall/group/search_item", "/api/interfaces/overview/interfaces_info"}
	raw, errs := make([]json.RawMessage, len(paths)), make([]error, len(paths))
	var wg sync.WaitGroup
	for i, p := range paths {
		wg.Add(1)
		go func() { defer wg.Done(); errs[i] = a.opn.Get(ctx, p, &raw[i]) }()
	}
	wg.Wait()
	for i := range 3 { // groups and routes are optional: what needs them is "maybe"
		if errs[i] != nil {
			return nil, errs[i]
		}
	}
	w := &whyRules{pfNet: pfNet{names: map[string]string{}, devs: map[string]string{}, nets: map[string][]*net.IPNet{}, addrs: map[string][]string{}, self: map[string]bool{},
		groups: map[string][]string{}, in: map[string][]string{}, known: map[string]bool{}, routes: map[string][]*net.IPNet{}}}
	if errs[4] == nil {
		w.routes = parseRoutes(raw[4])
	}
	var err error
	if w.rules, err = ParsePfRules(raw[0]); err != nil {
		return nil, err
	}
	if w.forwards, err = ParseRedirects(raw[1]); err != nil {
		return nil, err
	}
	if w.aliases, err = ParseAliases(raw[2]); err != nil {
		return nil, err
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	for k, d := range a.ifdevs {
		w.devs[k], w.names[k] = d, a.ifkeys[k]
		for _, n := range a.ifnets {
			if n.device == d {
				w.nets[k] = append(w.nets[k], n.net)
				if n.ip != "" {
					w.addrs[k] = append(w.addrs[k], n.ip)
				}
			}
		}
		for group, dev := range map[string]string{"wireguard": "wg", "openvpn": "ovpn", "enc0": "ipsec"} {
			w.groups[group] = append([]string{}, w.groups[group]...)
			if strings.HasPrefix(d, dev) {
				w.groups[group] = append(w.groups[group], k)
			}
		}
	}
	for ip := range a.fwIPs {
		w.self[ip] = true
	}
	if errs[3] == nil {
		if rows, s, err := ruleRows(raw[3]); err == nil {
			for _, x := range rows {
				if m := s(x, "members"); m != "" {
					w.groups[s(x, "ifname")] = strings.Split(m, ",")
				}
			}
		}
	}
	return w, nil
}

// parseRoutes reads the private networks that are reached through each interface.
func parseRoutes(b []byte) map[string][]*net.IPNet {
	var r struct {
		Rows []struct {
			Key    string   `json:"identifier"`
			Routes []string `json:"routes"`
		} `json:"rows"`
	}
	out := map[string][]*net.IPNet{}
	json.Unmarshal(b, &r)
	for _, x := range r.Rows {
		for _, s := range x.Routes {
			if _, n, err := net.ParseCIDR(s); err == nil && x.Key != "" && x.Key != "wan" && n.IP.To4() != nil && isPrivate(n.IP) {
				out[x.Key] = append(out[x.Key], n)
			}
		}
	}
	return out
}

// learn asks OPNsense which aliases hold these addresses.
func (w *whyRules) learn(ctx context.Context, o *OPN, ips ...net.IP) {
	var wg sync.WaitGroup
	var mu sync.Mutex
	ask := []string{}
	for _, ip := range ips {
		if s := ip.String(); !w.known[s] && !slices.Contains(ask, s) {
			ask = append(ask, s)
		}
	}
	for _, s := range ask {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var r struct {
				Status  string   `json:"status"`
				Matches []string `json:"matches"`
			}
			if o.Post(ctx, "/api/firewall/alias_util/find_references", map[string]string{"ip": s}, &r) != nil || r.Status != "ok" {
				return // stays unknown: rules with an alias are "maybe" for it
			}
			mu.Lock()
			w.known[s], w.in[s] = true, r.Matches
			mu.Unlock()
		}()
	}
	wg.Wait()
}

// wan is the interface to the internet, and the address of the firewall there.
func (w *whyRules) wan() (string, net.IP) {
	if l := w.addrs["wan"]; len(l) > 0 {
		return "wan", net.ParseIP(l[0])
	}
	return "wan", nil
}

// forwardTo finds how to come in from the internet for a device: the port outside that a
// port forward sends to this port of it. Unsure are those that may lead there.
func (w *whyRules) forwardTo(dst net.IP, port int, proto string) (out int, ok bool, unsure []pfRule) {
	for _, r := range w.forwards {
		if r.NoRdr || w.iface(r, "wan") == no || r.Proto != "" && r.Proto != "any" && r.Proto != "tcp/udp" && r.Proto != proto {
			continue
		}
		leads := w.holds(r.Target, dst) // a list, with names or addresses
		if t := w.address(r.Target); t != nil {
			leads = triOf(t.Equal(dst))
		}
		if leads == no {
			continue
		}
		if leads == maybe {
			unsure = append(unsure, r)
			continue
		}
		if proto == "icmp" {
			return port, true, nil
		}
		if r.TPort == "" {
			if w.holdsPort(r.DPort, port, 0) == yes {
				return port, true, nil
			}
			continue
		}
		// the port inside: find the port outside that ends there
		first, _, _ := strings.Cut(strings.ReplaceAll(r.DPort, ":", "-"), "-")
		in, _, _ := strings.Cut(strings.ReplaceAll(r.TPort, ":", "-"), "-")
		f, ok1 := w.portNumber(first)
		n, ok2 := w.portNumber(in)
		if !ok1 || !ok2 {
			continue
		}
		if out := f + port - n; out > 0 && w.holdsPort(r.DPort, out, 0) == yes {
			return out, true, nil
		}
	}
	return 0, false, unsure
}

// whyPath follows a connection through the firewall, and adds its steps to y.
func (a *App) whyPath(ctx context.Context, w *whyRules, y *Why, src, dst net.IP) {
	var unsure []pfRule
	doubt := false // the answer rests on a guess
	defer func() { a.whyUnsure(w, y, unsure, doubt) }()
	w.aim = dst
	wan, wanIP := w.wan()
	from, to := w.keyOf(src), w.keyOf(dst)
	port := y.Port
	if from == "" && to == "" {
		y.Verdict, y.Title = "unsure", "Neither side is on your network"
		y.step("Firewall", "info", "This traffic does not come past your firewall.")
		return
	}
	tunnel := strings.HasPrefix(w.devs[from], "wg") || strings.HasPrefix(w.devs[from], "ovpn")
	if from != "" && from == to && !w.self[dst.String()] && !w.self[src.String()] && !tunnel {
		y.Verdict, y.Title = "direct", "Both are on "+w.ifname(from)+", so the firewall does not see it"
		y.step("Firewall", "info", "Devices on one network talk to each other directly. If it fails, look at the device itself.")
		return
	}
	if from == "" || from == wan && !w.self[src.String()] {
		if from == "" && isPrivate(src) {
			y.step("Network", "maybe", "%s is on no network of the firewall that fwdash knows. It is checked as if it comes in on %s.", src, w.ifname(wan))
			doubt = true
		}
		from = wan
		if !w.self[dst.String()] && isPrivate(dst) { // from the internet to a device: only with a port forward
			out, ok, u := w.forwardTo(dst, port, y.Proto)
			if !ok || wanIP == nil {
				unsure = append(unsure, u...)
				doubt = doubt || wanIP == nil
				y.Verdict, y.Title = "blocked", "No port forward leads to it"
				y.step("Port forward", "block", "From the internet a device can only be reached through a port forward, and none leads to %s.", atPort(y.Dst.IP, port, y.Proto))
				return
			}
			dst, port = wanIP, out
		}
	}
	if to == "" && isPrivate(dst) {
		y.step("Network", "maybe", "%s is on no network of the firewall that fwdash knows.", dst)
		doubt = true
	}
	p := packet{key: from, dir: "in", src: src, dst: dst, proto: y.Proto, port: port}
	passed := false
	if !w.self[src.String()] {
		q, fwd, u := w.redirect(w.forwards, p)
		unsure = append(unsure, u...)
		if fwd != nil {
			if strings.HasPrefix(fwd.Desc, "fwdash: sinkhole") {
				y.Verdict, y.Title = "sink", "It goes to the sinkhole"
				y.step("Sinkhole", "block", "This device gets its answer from the sinkhole. It never reaches %s.", dst)
				return
			}
			y.step("Port forward", "ok", "%s sends it to %s.", w.label(*fwd), atPort(q.dst.String(), q.port, y.Proto))
			w.learn(ctx, a.opn, q.dst)
			p, passed = q, fwd.Pass
		}
		if !passed {
			by, u := w.decide(w.rules, p)
			unsure = append(unsure, u...)
			if by == nil && !slices.ContainsFunc(w.rules, func(r pfRule) bool { return r.Auto }) {
				y.Verdict, y.Title, doubt = "blocked", "No rule allows this", true
				y.step("Rule", "maybe", "No rule allows it where it comes in on %s. OPNsense blocks what no rule allows, but this one did not list its own rules.", w.ifname(p.key))
				return
			}
			if a.whyRule(w, y, by, p) {
				return
			}
			if by != nil && by.Gateway != "" {
				if k := w.keyOf(p.dst); w.self[p.dst.String()] || k != "" && k != wan {
					y.Verdict, y.Title = "blocked", "A rule sends it to the gateway "+by.Gateway+" instead"
					y.step("Gateway", "block", "That rule sends everything it lets through to %s, also what is meant for %s, so it does not arrive. A rule above it without a gateway, for your own networks, solves that.", by.Gateway, w.ifname(k))
					return
				}
				y.step("Gateway", "info", "That rule sends it out through the gateway %s.", by.Gateway)
			}
		}
	}
	if !w.self[p.dst.String()] { // and out again on the other side
		out := packet{key: w.keyOf(p.dst), dir: "out", src: p.src, dst: p.dst, proto: p.proto, port: p.port}
		if out.key == "" || out.key == wan {
			out.key = wan
			if wanIP != nil && isPrivate(p.src) { // it leaves with the address of the firewall
				out.src = wanIP
				w.learn(ctx, a.opn, wanIP)
			}
		}
		by, u := w.decide(w.rules, out)
		unsure = append(unsure, u...)
		if by != nil && by.blocks() {
			a.whyRule(w, y, by, out)
			return
		}
	}
	y.Verdict, y.Title = "allowed", "The firewall lets this through"
}

func (w *pfNet) ifname(key string) string {
	if n := w.names[key]; n != "" {
		return n
	}
	return key
}

func atPort(ip string, port int, proto string) string {
	if proto == "icmp" {
		return ip
	}
	return fmt.Sprintf("%s port %d", ip, port)
}

// whyRule adds the rule that decides, and says whether it blocks.
func (a *App) whyRule(w *whyRules, y *Why, by *pfRule, p packet) bool {
	where := map[string]string{"in": "comes in on ", "out": "goes out on "}[p.dir] + w.ifname(p.key)
	if by == nil {
		y.step("Rule", "ok", "No rule is about it where it %s.", where)
		return false
	}
	if !by.blocks() {
		y.step("Rule", "ok", "The rule %s lets it through where it %s.", w.label(*by), where)
		return false
	}
	y.Verdict, y.Title = "blocked", "By the rule "+w.label(*by)
	y.step("Rule", "block", "The rule %s stops it where it %s.", w.label(*by), where)
	if by.Auto && strings.HasPrefix(by.Desc, "Default deny") {
		y.Title = "No rule allows this"
		y.Steps[len(y.Steps)-1].Text = "No rule allows it where it " + where + ", and OPNsense blocks what no rule allows."
		return true
	}
	if title, text := a.whyList(w, by, p); title != "" {
		y.Title = title
		y.step("List", "block", "%s", text)
	}
	return true
}

// whyList explains a block by a list: the country block, the blocklist, a paused device.
func (a *App) whyList(w *whyRules, by *pfRule, p packet) (title, text string) {
	for _, side := range []struct {
		spec string
		not  bool
		ip   net.IP
	}{{by.Src, by.SrcNot, p.src}, {by.Dst, by.DstNot, p.dst}} {
		ip := side.ip.String()
		for _, name := range strings.Split(side.spec, ",") {
			name = strings.TrimSpace(name)
			al, ok := w.aliases[name]
			if !ok || slices.Contains(w.in[ip], name) == side.not {
				continue
			}
			switch {
			case name == pauseAlias:
				return a.whyPaused(ip)
			case name == blocklistAlias:
				return "You blocked " + ip, ip + " is on the blocklist of fwdash."
			case al.Type == "geoip":
				cc := a.geo.Lookup(ip).CC
				land := countryName(cc)
				if cc == "" || cc == "LAN" {
					land = "This address"
				}
				if side.not {
					return land + " is not on your list of allowed countries", fmt.Sprintf("%s is not in the country list %s, and the rule stops everything else.", ip, name)
				}
				return land + " is a blocked country", fmt.Sprintf("%s is in the country list %s.", ip, name)
			case strings.HasPrefix(name, "crowdsec"):
				return "CrowdSec blocks " + ip, fmt.Sprintf("%s is on the list %s.", ip, name)
			case al.Type == "external" || al.Type == "urltable" || al.Type == "urljson" || al.Type == "url":
				return ip + " is on the list " + name, "That list is downloaded or filled by OPNsense."
			case !side.not:
				return "", ""
			}
		}
	}
	return "", ""
}

func (a *App) whyPaused(ip string) (title, text string) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, h := range a.more.Held {
		if slices.Contains(h.IPs, ip) {
			return "This device waits for your approval", "New devices on " + h.Iface + " have no internet until you approve them."
		}
	}
	at := func(ms int64) string { return time.UnixMilli(ms).Format("15:04") }
	if until, ok := a.more.Paused[ip]; ok {
		if until > 0 {
			return "Its internet is paused", "Paused in fwdash until " + at(until) + "."
		}
		return "Its internet is paused", "Paused in fwdash until you resume it."
	}
	if end, ok := a.more.SchedOn[ip]; ok {
		return "Its internet is paused by a schedule", "The schedule in fwdash ends at " + at(end) + "."
	}
	return "Its internet is paused", "It is on the list of paused devices."
}

// whyUnsure tells which rules could make the answer another one.
func (a *App) whyUnsure(w *whyRules, y *Why, l []pfRule, doubt bool) {
	seen := map[string]bool{}
	for _, r := range l {
		t := w.label(r)
		if seen[t] || len(seen) == 3 {
			continue
		}
		seen[t] = true
		why := r.Cond
		if why == "" {
			why = "it uses a list or a name that fwdash cannot look into"
		}
		y.step("Not certain", "maybe", "The rule %s could change this: %s.", t, why)
	}
	if len(l) == 0 && !doubt {
		return
	}
	switch y.Verdict {
	case "allowed":
		y.Verdict, y.Title = "unsure", "Probably let through, but not certain"
	case "blocked":
		y.Verdict, y.Title = "unsure", "Probably blocked, but not certain"
	}
}

// ---------- the API ----------

func (a *App) whyEnd(w *whyRules, host string, ip net.IP) whyEnd {
	s := ip.String()
	e := whyEnd{Host: host, IP: s, CC: a.geo.Lookup(s).CC}
	if k := w.keyOf(ip); k != "" {
		e.Net = w.ifname(k)
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	e.Name = a.nameOf(s)
	if w.self[s] {
		e.Name = "OPNsense"
	}
	return e
}

func (a *App) why(ctx context.Context, src, dst, proto string, port int) (*Why, error) {
	_, from, err := a.whyFind(ctx, src)
	if err != nil {
		return nil, err
	}
	if from == nil {
		return nil, errors.New("fill in a device or an address under From, not a name on the internet")
	}
	host, dests, err := a.whyFind(ctx, dst)
	if err != nil {
		return nil, err
	}
	a.mu.RLock()
	blind := len(a.ifnets) == 0
	a.mu.RUnlock()
	if blind {
		a.loadInterfaces(ctx)
	}
	w, err := a.loadWhy(ctx)
	if err != nil {
		return nil, err
	}
	y := &Why{Port: port, Proto: proto, Steps: []whyStep{}, Log: []FwEvent{}}
	y.Src = a.whyEnd(w, "", from[0])
	inside := w.keyOf(from[0]) != ""
	if host != "" {
		y.Dst = whyEnd{Host: host}
		var own []net.IP
		if inside && len(a.ags) > 0 {
			var stopped bool
			if stopped, own = a.whyDNS(ctx, y, host, y.Src.IP); stopped {
				y.Verdict, y.Title = "blocked", "The DNS filter blocks "+host
				return y, nil
			}
		}
		if dests = own; len(dests) == 0 {
			if dests, err = whyLookup(ctx, host); err != nil {
				var ne *net.DNSError
				if errors.As(err, &ne) && !ne.IsNotFound {
					return nil, fmt.Errorf("the address of %s could not be looked up", host)
				}
				dests = nil
			}
		}
		dests = slices.DeleteFunc(slices.Clone(dests), func(ip net.IP) bool { return ip.IsUnspecified() || ip.To4() == nil })
		if len(dests) == 0 {
			y.Verdict, y.Title = "unsure", host+" has no address"
			y.step("DNS", "maybe", "The name was looked up, but no IPv4 address came back. It does not exist, or a DNS server blocks it.")
			return y, nil
		}
		slices.SortFunc(dests, func(p, q net.IP) int { return strings.Compare(p.String(), q.String()) })
		dests = slices.CompactFunc(dests, net.IP.Equal)
	}
	total := len(dests)
	if len(dests) > whyAddrs {
		dests = dests[:whyAddrs]
	}
	w.learn(ctx, a.opn, append(slices.Clone(dests), from[0])...)
	var best *Why
	stopped := 0
	for _, ip := range dests {
		one := &Why{Port: port, Proto: proto}
		one.Dst = a.whyEnd(w, host, ip)
		a.whyPath(ctx, w, one, from[0], ip)
		bad := one.Verdict == "blocked" || one.Verdict == "sink"
		if bad {
			stopped++
		}
		if best == nil || bad && stopped == 1 {
			best = one
		}
	}
	y.Verdict, y.Title, y.Dst, y.Steps = best.Verdict, best.Title, best.Dst, append(y.Steps, best.Steps...)
	if stopped > 0 && stopped < len(dests) {
		y.Verdict = "partly"
		y.step("Addresses", "maybe", "%s has %d addresses; %d of the %d that were checked are stopped. It can work one moment and fail the next.", host, total, stopped, len(dests))
	}
	a.whyRest(ctx, y, dests)
	return y, nil
}

// whyRest adds what the rules do not tell: Suricata, Zenarmor, and what the log has.
func (a *App) whyRest(ctx context.Context, y *Why, dests []net.IP) {
	day := time.Now().Add(-24 * time.Hour).UnixMilli()
	marks, args := []string{}, []any{day, y.Src.IP}
	for _, ip := range dests {
		marks, args = append(marks, "?"), append(args, ip.String())
	}
	in := strings.Join(marks, ",")
	n := 0
	var sig string
	if a.st.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(MAX(sig),'') FROM alerts WHERE ts>=? AND src=? AND dst IN (`+in+`) AND action IN (`+blockedActions+`)`, args...).Scan(&n, &sig) == nil && n > 0 {
		y.step("Suricata", "block", "Suricata stopped this %d× in the last 24 hours: %s", n, sig)
		if y.Verdict == "allowed" {
			y.Verdict, y.Title = "partly", "The rules allow it, but Suricata stopped it"
		}
	}
	a.mu.RLock()
	zen := a.zen.Engine && !a.zen.Bypass
	a.mu.RUnlock()
	if zen && y.Verdict != "blocked" && y.Verdict != "direct" && y.Verdict != "sink" {
		y.step("Zenarmor", "info", "Zenarmor runs too and has rules of its own. They are not part of this check.")
	}
	rows, err := a.st.db.QueryContext(ctx, `SELECT ts, action, iface, dir, proto, src, sport, dst, dport, rule, cc FROM fw WHERE ts>=? AND src=? AND dst IN (`+in+`) ORDER BY ts DESC LIMIT 5`, args...)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var e FwEvent
		if rows.Scan(&e.TS, &e.Action, &e.Iface, &e.Dir, &e.Proto, &e.Src, &e.Sport, &e.Dst, &e.Dport, &e.Rule, &e.CC) == nil {
			y.Log = append(y.Log, e)
		}
	}
}

// GET /api/why?src=…&dst=…&port=443&proto=tcp
func (a *App) handleWhy(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	proto := strings.ToLower(q.Get("proto"))
	if proto == "" {
		proto = "tcp"
	}
	port := 443
	if s := q.Get("port"); s != "" {
		port, _ = strconv.Atoi(s)
	}
	if proto != "tcp" && proto != "udp" && proto != "icmp" || proto != "icmp" && (port < 1 || port > 65535) {
		jsonErr(w, 400, "give a port from 1 to 65535, with tcp or udp, or a ping")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	y, err := a.why(ctx, q.Get("src"), q.Get("dst"), proto, port)
	if err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	writeJSON(w, y)
}
