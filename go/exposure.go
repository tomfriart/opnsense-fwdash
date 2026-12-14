package main

// What the internet can reach: port forwards and WAN pass rules.

import (
	"context"
	"encoding/json"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Exposed struct {
	Kind    string `json:"kind"` // "forward" or "rule"
	Desc    string `json:"desc"`
	Iface   string `json:"iface"`
	Proto   string `json:"proto"`
	Port    string `json:"port"`
	Source  string `json:"source"`
	Target  string `json:"target,omitempty"`
	TPort   string `json:"tport,omitempty"`
	Enabled bool   `json:"enabled"`
	Packets int64  `json:"packets"`       // rules only (pf has no NAT counters)
	States  int    `json:"states"`        // open connections now
	Blocked int64  `json:"blocked"`       // blocked attempts on this port, 24 h
	Geo     string `json:"geo"`           // what GeoIP does to this traffic
	Via     string `json:"via,omitempty"` // "tunnel": reached through a VPN tunnel
	keys    string // the interface keys ("wan", "opt12")
	uuid    string // rules: to find their counters
}

// rulePackets returns the list with the rule counters filled in, and true
// when one changed. The list is copied: a send may still be reading it.
func rulePackets(in []Exposed, rules []RuleUse) ([]Exposed, bool) {
	list := append([]Exposed(nil), in...)
	n := map[string]int64{}
	for _, r := range rules {
		n[r.UUID] = r.Packets
	}
	changed := false
	for i := range list {
		if v, ok := n[list[i].uuid]; ok && list[i].uuid != "" && list[i].Packets != v {
			list[i].Packets, changed = v, true
		}
	}
	return list, changed
}

// fwdReach tells how the internet reaches a forward on these interface keys:
// "wan", "tunnel" (a VPN whose far end may forward to it, such as a VPS),
// or "" for an internal network the internet cannot reach.
func fwdReach(keys string, devs map[string]string) string {
	if onWAN(keys) {
		return "wan"
	}
	for _, k := range strings.Split(keys, ",") {
		k = strings.TrimSpace(k)
		switch k {
		case "openvpn", "wireguard", "ipsec", "enc0":
			return "tunnel"
		}
		for _, p := range []string{"wg", "ovpn", "tun", "tap", "ipsec", "gif", "gre"} {
			if strings.HasPrefix(devs[k], p) {
				return "tunnel"
			}
		}
	}
	return ""
}

// ruleFacesInternet: an inbound, user-made rule on WAN, or a floating rule
// with no interface, which applies to every interface including WAN.
func ruleFacesInternet(ifs, dir, auto string) bool {
	if auto == "1" || auto == "true" || dir == "out" {
		return false
	}
	return ifs == "" || onWAN(ifs)
}

var selfIP = regexp.MustCompile(`^(wan|lan|opt\d+)ip$`)

// selfTarget: "" for the firewall's own addresses (wanip, (self), lanip).
func selfTarget(t string) string {
	if t == "(self)" || selfIP.MatchString(t) {
		return ""
	}
	return t
}

func ParseForwards(b []byte) ([]Exposed, error) {
	var r struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	s := func(m map[string]any, k string) string { v, _ := m[k].(string); return v }
	out := []Exposed{}
	for _, x := range r.Rows {
		if auto, _ := x["is_automatic"].(bool); auto {
			continue
		}
		src := s(x, "%source.network")
		if src == "" {
			src = s(x, "source.network")
		}
		if src == "" {
			src = "any"
		}
		if s(x, "source.not") == "1" {
			src = "not " + src
		}
		out = append(out, Exposed{Kind: "forward", Desc: s(x, "descr"), Iface: s(x, "%interface"), Proto: strings.ToUpper(s(x, "protocol")),
			Port: s(x, "destination.port"), Source: src, Target: selfTarget(s(x, "target")), TPort: s(x, "local-port"), Enabled: s(x, "disabled") != "1", keys: s(x, "interface")})
	}
	return out, nil
}

func (a *App) pollExposure(ctx context.Context) error {
	var fwd, rules json.RawMessage
	if err := a.opn.Get(ctx, "/api/firewall/d_nat/search_rule", &fwd); err != nil {
		return err
	}
	all, err := ParseForwards(fwd)
	if err != nil {
		return err
	}
	a.mu.RLock()
	devs := a.ifdevs
	a.mu.RUnlock()
	list := []Exposed{}
	for _, e := range all {
		switch fwdReach(e.keys, devs) {
		case "wan":
			list = append(list, e)
		case "tunnel":
			e.Via = "tunnel"
			list = append(list, e)
		}
	}
	// open WAN rules: enabled pass rules on a WAN-type interface, inbound
	if err := a.opn.Get(ctx, "/api/firewall/filter/search_rule", &rules); err == nil {
		var r struct {
			Rows []map[string]any `json:"rows"`
		}
		json.Unmarshal(rules, &r)
		a.mu.RLock()
		stats := map[string]RuleUse{}
		for _, ru := range a.rules {
			stats[ru.UUID] = ru
		}
		a.mu.RUnlock()
		s := func(m map[string]any, k string) string { v, _ := m[k].(string); return v }
		a.mu.RLock()
		geoAliases := map[string]bool{}
		for _, al := range a.blocked.Aliases {
			geoAliases[al] = true
		}
		a.mu.RUnlock()
		// rules are evaluated by sort_order (priority group + sequence); first match wins
		geoOrder := -1.0
		for _, x := range r.Rows {
			if geoAliases[s(x, "source_net")] && s(x, "enabled") == "1" && (s(x, "action") == "block" || s(x, "action") == "reject") {
				if o, err := strconv.ParseFloat(s(x, "sort_order"), 64); err == nil && (geoOrder < 0 || o < geoOrder) {
					geoOrder = o
				}
			}
		}
		for _, x := range r.Rows {
			ifc := s(x, "%interface")
			auto := s(x, "is_automatic")
			if b, ok := x["is_automatic"].(bool); ok && b {
				auto = "1"
			}
			if s(x, "action") != "pass" || !ruleFacesInternet(s(x, "interface"), s(x, "direction"), auto) {
				continue
			}
			if s(x, "interface") == "" {
				ifc = "all interfaces (floating)"
			}
			src := s(x, "source_net")
			if s(x, "source_not") == "1" {
				src = "not " + src
			}
			port := s(x, "destination_port")
			if port == "" {
				port = "any"
			}
			e := Exposed{Kind: "rule", Desc: s(x, "description"), Iface: ifc, Proto: strings.ToUpper(s(x, "protocol")), Port: port,
				Source: src, Target: selfTarget(s(x, "destination_net")), Enabled: s(x, "enabled") == "1", uuid: s(x, "uuid")}
			if st, ok := stats[s(x, "uuid")]; ok {
				e.Packets = st.Packets
			}
			if o, err := strconv.ParseFloat(s(x, "sort_order"), 64); err == nil && geoOrder >= 0 && (src == "any" || src == "") {
				if o > geoOrder {
					e.Geo = "geo" // filled in below
				} else {
					e.Geo = "before the GeoIP rule: open to every country"
				}
			}
			list = append(list, e)
		}
	}
	// current connections and blocked attempts per forwarded port
	day := time.Now().Add(-24 * time.Hour).UnixMilli()
	a.mu.RLock()
	bl := a.blocked
	a.mu.RUnlock()
	for i := range list {
		e := &list[i]
		if e.Geo == "geo" {
			if bl.Mode == "allow" {
				e.Geo = "only from " + strings.Join(bl.Countries, ", ")
			} else if bl.Mode == "deny" {
				e.Geo = "except blocked countries"
			}
		}
		if p, err := strconv.Atoi(e.Port); err == nil && e.Enabled {
			a.st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM fw WHERE ts>=? AND action='block' AND dport=? AND dir='in'`, day, p).Scan(&e.Blocked)
		}
		if e.Kind == "forward" && e.Enabled && net.ParseIP(e.Target) != nil {
			var st struct {
				Rows []struct {
					DstAddr string `json:"dst_addr"`
					DstPort string `json:"dst_port"`
				} `json:"rows"`
			}
			if a.opn.Post(ctx, "/api/diagnostics/firewall/query_states", map[string]any{"current": 1, "rowCount": 500, "searchPhrase": e.Target}, &st) == nil {
				for _, s := range st.Rows {
					if s.DstAddr == e.Target && (e.TPort == "" || s.DstPort == e.TPort) {
						e.States++
					}
				}
			}
		}
	}
	a.mu.Lock()
	a.more.Exposure, _ = rulePackets(list, a.rules) // counters that came in while this ran
	a.mu.Unlock()
	a.sendMore("exposure")
	return nil
}

// onWAN tells whether a rule's interface list ("wan" or "lan,wan") holds
// the interface OPNsense calls "wan", whatever its description.
func onWAN(ifs string) bool {
	for _, k := range strings.Split(ifs, ",") {
		if strings.TrimSpace(k) == "wan" {
			return true
		}
	}
	return false
}
