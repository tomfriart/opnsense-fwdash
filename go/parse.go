package main

import (
	"encoding/json"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---------- firewall log ----------

type FwEvent struct {
	TS     int64   `json:"ts"` // unix ms
	Action string  `json:"action"`
	Iface  string  `json:"iface"`
	Dir    string  `json:"dir"`
	Proto  string  `json:"proto"`
	Src    string  `json:"src"`
	Sport  int     `json:"sport,omitempty"`
	Dst    string  `json:"dst"`
	Dport  int     `json:"dport,omitempty"`
	Rule   string  `json:"rule"`
	CC     string  `json:"cc"`            // country of the remote side
	SrcCC  string  `json:"srcCC"`         // country of the source
	Lat    float64 `json:"lat,omitempty"` // approximate place of the remote side (city level, not stored)
	Lon    float64 `json:"lon,omitempty"`
	Digest string  `json:"-"`
}

type rawFw struct {
	Action    string `json:"action"`
	Interface string `json:"interface"`
	Dir       string `json:"dir"`
	Proto     string `json:"protoname"`
	Src       string `json:"src"`
	Dst       string `json:"dst"`
	Sport     string `json:"srcport"`
	Dport     string `json:"dstport"`
	Label     string `json:"label"`
	RuleNr    string `json:"rulenr"`
	Digest    string `json:"__digest__"`
}

// ParseFw turns one OPNsense live-log JSON line into an event.
// ifnames maps devices (vlan0.20) to their description (WAN).
func ParseFw(b []byte, ifnames map[string]string, now time.Time) (FwEvent, bool) {
	var r rawFw
	if json.Unmarshal(b, &r) != nil || r.Action == "" || r.Src == "" {
		return FwEvent{}, false
	}
	ev := FwEvent{
		TS:     now.UnixMilli(),
		Action: strings.ToLower(r.Action),
		Iface:  r.Interface,
		Dir:    r.Dir,
		Proto:  strings.ToUpper(r.Proto),
		Src:    r.Src,
		Dst:    r.Dst,
		Rule:   r.Label,
		Digest: r.Digest,
	}
	if n, ok := ifnames[r.Interface]; ok {
		ev.Iface = n
	}
	ev.Sport, _ = strconv.Atoi(r.Sport)
	ev.Dport, _ = strconv.Atoi(r.Dport)
	if ev.Rule == "" && r.RuleNr != "" {
		ev.Rule = "rule " + r.RuleNr
	}
	if ev.Action == "rdr" || ev.Action == "nat" || ev.Action == "binat" {
		ev.Action = "pass"
	}
	if ev.Action != "pass" {
		ev.Action = "block" // block + reject
	}
	return ev, true
}

// RemoteIP is the "other side" of an event: the non-private address,
// preferring the source.
func (e FwEvent) RemoteIP() string {
	if ip := net.ParseIP(e.Src); ip != nil && !isPrivate(ip) {
		return e.Src
	}
	if ip := net.ParseIP(e.Dst); ip != nil && !isPrivate(ip) {
		return e.Dst
	}
	return ""
}

// ---------- Suricata ----------

type Alert struct {
	TS     int64   `json:"ts"`
	SID    int     `json:"sid"`
	Sig    string  `json:"sig"`
	Sev    string  `json:"sev"` // High / Med / Low
	Class  string  `json:"class"`
	Proto  string  `json:"proto"`
	Src    string  `json:"src"`
	Sport  int     `json:"sport,omitempty"`
	Dst    string  `json:"dst"`
	Dport  int     `json:"dport,omitempty"`
	CC     string  `json:"cc"`
	Action string  `json:"action"`
	Iface  string  `json:"iface"`
	Real   string  `json:"real,omitempty"` // the sender behind our own proxy, from X-Forwarded-For (see realSender)
	Via    string  `json:"via,omitempty"`  // how that sender's traffic came in, e.g. "VPSTunnel (wg3)" (not stored)
	Lat    float64 `json:"lat,omitempty"`  // approximate place of the remote side (not stored)
	Lon    float64 `json:"lon,omitempty"`
	Key    string  `json:"-"`
}

type rawAlerts struct {
	Rows []struct {
		Timestamp string `json:"timestamp"`
		FlowID    int64  `json:"flow_id"`
		Iface     string `json:"in_iface"`
		Src       string `json:"src_ip"`
		Sport     int    `json:"src_port"`
		Dst       string `json:"dest_ip"`
		Dport     int    `json:"dest_port"`
		Proto     string `json:"proto"`
		Alert     string `json:"alert"`
		SID       int    `json:"alert_sid"`
		Action    string `json:"alert_action"`
		Direction string `json:"direction"`
		HTTP      struct {
			XFF string `json:"xff"`
		} `json:"http"`
	} `json:"rows"`
}

func ParseAlerts(b []byte, ifnames map[string]string) ([]Alert, error) {
	var r rawAlerts
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	out := make([]Alert, 0, len(r.Rows))
	at := map[string]int{} // key -> index in out
	for _, x := range r.Rows {
		t, err := time.Parse("2006-01-02T15:04:05.999999-0700", x.Timestamp)
		if err != nil {
			continue
		}
		a := Alert{
			TS: t.UnixMilli(), SID: x.SID, Sig: x.Alert, Proto: x.Proto,
			Src: x.Src, Sport: x.Sport, Dst: x.Dst, Dport: x.Dport,
			Action: x.Action, Iface: x.Iface, Sev: "Low",
			Key: x.Timestamp + "/" + strconv.FormatInt(x.FlowID, 10) + "/" + strconv.Itoa(x.SID),
		}
		if n, ok := ifnames[x.Iface]; ok {
			a.Iface = n
		}
		a.Real = realSender(x.Src, x.Direction, x.HTTP.XFF)
		// Divert (IPS) mode logs a dropped request twice under one key: a
		// "drop" record and an "alert" record that has the HTTP fields
		if i, ok := at[a.Key]; ok {
			if out[i].Real == "" {
				out[i].Real = a.Real
			}
			if out[i].Iface == "" {
				out[i].Iface = a.Iface
			}
			if a.Action == "blocked" {
				out[i].Action = a.Action
			}
			continue
		}
		at[a.Key] = len(out)
		out = append(out, a)
	}
	// oldest first
	sort.SliceStable(out, func(i, j int) bool { return out[i].TS < out[j].TS })
	return out, nil
}

// realSender is the client address that a proxy of ours (a private source,
// such as the VPS at the far end of a WireGuard tunnel) put in the
// X-Forwarded-For header: the rightmost public entry, because the proxy
// appends; entries further left are whatever the client wrote. From a public
// source the header is only the sender's own claim, and on a reply
// (to_client) the source is our server, so then the answer is "".
func realSender(src, direction, xff string) string {
	s := net.ParseIP(src)
	if xff == "" || direction == "to_client" || s == nil || !isPrivate(s) {
		return ""
	}
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		p := strings.Trim(strings.TrimSpace(parts[i]), "\"")
		if h, _, err := net.SplitHostPort(p); err == nil {
			p = h
		}
		ip := net.ParseIP(strings.Trim(p, "[]"))
		if ip == nil {
			return "" // not an address: don't guess past it
		}
		if !isPrivate(ip) {
			return ip.String()
		}
	}
	return ""
}

// SevFromRule maps an ET signature_severity to our three levels.
func SevFromRule(s string) string {
	switch strings.ToLower(s) {
	case "critical", "major":
		return "High"
	case "minor":
		return "Med"
	}
	return "Low"
}

// ---------- GeoIP block rules ----------

type Blocked struct {
	Mode      string   `json:"mode"`      // "allow": everything except Countries is blocked; "deny": Countries are blocked; "" none
	Countries []string `json:"countries"` // alias content
	Aliases   []string `json:"aliases"`
	Rules     []string `json:"rules"`
	Hits      int64    `json:"hits"` // packets blocked by the alias (OPNsense counters)
	Updated   int64    `json:"updated"`
}

type rawAliases struct {
	Rows []struct {
		Name    string `json:"name"`
		Type    string `json:"type"`
		Content string `json:"content"`
		Enabled string `json:"enabled"`
		InBlock string `json:"in_block_p"`
	} `json:"rows"`
}

type rawRules struct {
	Rows []struct {
		Enabled     string `json:"enabled"`
		Action      string `json:"action"`
		Description string `json:"description"`
		SourceNet   string `json:"source_net"`
		SourceNot   string `json:"source_not"`
		Interface   string `json:"interface"`
		Direction   string `json:"direction"`
	} `json:"rows"`
}

// ParseBlocked finds enabled block/reject rules whose source is a GeoIP alias.
func ParseBlocked(aliasJSON, rulesJSON []byte) (Blocked, error) {
	var a rawAliases
	var r rawRules
	if err := json.Unmarshal(aliasJSON, &a); err != nil {
		return Blocked{}, err
	}
	if err := json.Unmarshal(rulesJSON, &r); err != nil {
		return Blocked{}, err
	}
	type geo struct {
		cc   []string
		hits int64
	}
	geos := map[string]geo{}
	for _, x := range a.Rows {
		if strings.EqualFold(x.Type, "geoip") && x.Enabled != "0" {
			var cc []string
			for _, c := range strings.FieldsFunc(x.Content, func(r rune) bool { return r == '\n' || r == ',' || r == ' ' }) {
				cc = append(cc, strings.ToUpper(c))
			}
			h, _ := strconv.ParseInt(x.InBlock, 10, 64)
			geos[x.Name] = geo{cc, h}
		}
	}
	b := Blocked{Countries: []string{}, Aliases: []string{}, Rules: []string{}}
	set := map[string]bool{}
	seenAlias := map[string]bool{}
	for _, x := range r.Rows {
		if x.Enabled != "1" || x.Action == "pass" {
			continue
		}
		g, ok := geos[x.SourceNet]
		if !ok {
			continue
		}
		mode := "deny"
		if x.SourceNot == "1" {
			mode = "allow"
		}
		if b.Mode == "" {
			b.Mode = mode
		}
		if mode != b.Mode {
			continue // mixing allow- and deny-lists: keep the first kind
		}
		b.Rules = append(b.Rules, x.Description)
		if !seenAlias[x.SourceNet] {
			seenAlias[x.SourceNet] = true
			b.Aliases = append(b.Aliases, x.SourceNet)
			b.Hits += g.hits
			for _, c := range g.cc {
				if !set[c] {
					set[c] = true
					b.Countries = append(b.Countries, c)
				}
			}
		}
	}
	sort.Strings(b.Countries)
	return b, nil
}

// IsBlocked says whether traffic from a country is blocked by the GeoIP rules.
func (b Blocked) IsBlocked(cc string) bool {
	if cc == "" || cc == "LAN" || b.Mode == "" {
		return false
	}
	in := false
	for _, c := range b.Countries {
		if c == cc {
			in = true
			break
		}
	}
	if b.Mode == "allow" {
		return !in
	}
	return in
}

// ---------- top talkers ----------

type Peer struct {
	Addr   string `json:"addr"`
	Bps    int64  `json:"bps"`
	CC     string `json:"cc,omitempty"`
	Org    string `json:"org,omitempty"`
	Host   string `json:"host,omitempty"`   // reverse DNS
	Domain string `json:"domain,omitempty"` // looked up by this client (Unbound)
}

type Talker struct {
	IP    string `json:"ip"`
	Iface string `json:"iface"`
	Down  int64  `json:"down"` // bits/s towards the client
	Up    int64  `json:"up"`
	Name  string `json:"name,omitempty"`
	Peers []Peer `json:"peers"`
}

type rawTop map[string]struct {
	Records []struct {
		Address string   `json:"address"`
		In      int64    `json:"rate_bits_in"`
		Out     int64    `json:"rate_bits_out"`
		Tags    []string `json:"tags"`
		Details []struct {
			Address string `json:"address"`
			Bits    int64  `json:"rate_bits"`
		} `json:"details"`
	} `json:"records"`
}

// ParseTop reads /api/diagnostics/traffic/top/<ifs> for client-side
// interfaces. Records are the local hosts; details are who they talk to.
func ParseTop(b []byte, ifdescr map[string]string, skip map[string]bool) ([]Talker, error) {
	var r rawTop
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	var out []Talker
	for ifname, v := range r {
		for _, rec := range v.Records {
			if skip[rec.Address] {
				continue // the firewall's own addresses
			}
			ip := net.ParseIP(rec.Address)
			if ip == nil || !isPrivate(ip) || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
				continue
			}
			// rate_bits_in is traffic arriving at the host (download), verified with a
			// rate-limited test download: it showed as "in" and as WAN "in".
			t := Talker{IP: rec.Address, Iface: ifdescr[ifname], Down: rec.In, Up: rec.Out}
			if t.Iface == "" {
				t.Iface = ifname
			}
			for _, d := range rec.Details {
				t.Peers = append(t.Peers, Peer{Addr: d.Address, Bps: d.Bits})
			}
			sort.Slice(t.Peers, func(i, j int) bool { return t.Peers[i].Bps > t.Peers[j].Bps })
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Down+out[i].Up > out[j].Down+out[j].Up })
	return out, nil
}

// internetShare is the part of a host's traffic that goes to internet
// addresses, from the rates per peer; with no peers known, all of it.
func internetShare(t Talker) float64 {
	var all, pub int64
	for _, p := range t.Peers {
		all += p.Bps
		if ip := net.ParseIP(p.Addr); ip != nil && !isPrivate(ip) && !ip.IsMulticast() {
			pub += p.Bps
		}
	}
	if all <= 0 {
		return 1
	}
	return float64(pub) / float64(all)
}

// ---------- WireGuard ----------

type WGPeer struct {
	Name     string `json:"name"`
	Tunnel   string `json:"tunnel"`
	Endpoint string `json:"endpoint"`
	HSAge    int64  `json:"hsAge"` // seconds, -1 = never
	RX       int64  `json:"rx"`
	TX       int64  `json:"tx"`
	Online   bool   `json:"online"`
}

func ParseWG(b []byte) ([]WGPeer, error) {
	var r struct {
		Rows []struct {
			Type     string          `json:"type"`
			Name     string          `json:"name"`
			IfName   string          `json:"ifname"`
			Endpoint string          `json:"endpoint"`
			Age      json.RawMessage `json:"latest-handshake-age"`
			RX       int64           `json:"transfer-rx"`
			TX       int64           `json:"transfer-tx"`
			Status   string          `json:"peer-status"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	var out []WGPeer
	for _, x := range r.Rows {
		if x.Type != "peer" {
			continue
		}
		age := int64(-1)
		if n, err := strconv.ParseInt(strings.Trim(string(x.Age), `"`), 10, 64); err == nil {
			age = n
		}
		ep := x.Endpoint
		if ep == "(none)" {
			ep = ""
		}
		out = append(out, WGPeer{Name: x.Name, Tunnel: x.IfName, Endpoint: ep, HSAge: age, RX: x.RX, TX: x.TX, Online: x.Status == "online"})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Tunnel != out[j].Tunnel {
			return out[i].Tunnel < out[j].Tunnel
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// ---------- DHCP leases (Kea) ----------

type Lease struct {
	IP       string `json:"ip"`
	MAC      string `json:"mac"`
	Hostname string `json:"hostname"`
	Vendor   string `json:"vendor"`
	Iface    string `json:"iface"`
	Expire   int64  `json:"expire"`
}

func ParseKea(b []byte) ([]Lease, error) {
	var r struct {
		Rows []struct {
			Address  string `json:"address"`
			HW       string `json:"hwaddr"`
			Hostname string `json:"hostname"`
			Vendor   string `json:"mac_info"`
			IfDescr  string `json:"if_descr"`
			Expire   int64  `json:"expire"`
			State    int    `json:"state"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	var out []Lease
	for _, x := range r.Rows {
		if x.HW == "" || x.State != 0 {
			continue
		}
		out = append(out, Lease{IP: x.Address, MAC: strings.ToLower(x.HW), Hostname: strings.TrimSuffix(x.Hostname, "."), Vendor: x.Vendor, Iface: x.IfDescr, Expire: x.Expire})
	}
	return out, nil
}

// ---------- gateways ----------

type Gateway struct {
	Name   string  `json:"name"`
	Status string  `json:"status"`
	Loss   float64 `json:"loss"`  // percent, -1 unknown
	Delay  float64 `json:"delay"` // ms, -1 unknown
	Online bool    `json:"online"`
}

func ParseGateways(b []byte) ([]Gateway, error) {
	var r struct {
		Items []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
			Loss   string `json:"loss"`
			Delay  string `json:"delay"`
			Trans  string `json:"status_translated"`
		} `json:"items"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	num := func(s string) float64 {
		f, err := strconv.ParseFloat(strings.Fields(s + " x")[0], 64)
		if err != nil {
			return -1
		}
		return f
	}
	var out []Gateway
	for _, x := range r.Items {
		out = append(out, Gateway{Name: x.Name, Status: x.Trans, Loss: num(x.Loss), Delay: num(x.Delay), Online: x.Status != "down" && x.Status != "force_down"})
	}
	return out, nil
}

// ---------- ARP table ----------

type ArpEntry struct {
	IP, MAC, Vendor, Hostname, Iface string
}

func ParseArp(b []byte) ([]ArpEntry, error) {
	var r struct {
		Rows []struct {
			MAC      string `json:"mac"`
			IP       string `json:"ip"`
			Expired  bool   `json:"expired"`
			Perm     bool   `json:"permanent"`
			Vendor   string `json:"manufacturer"`
			Hostname string `json:"hostname"`
			Iface    string `json:"intf_description"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	var out []ArpEntry
	for _, x := range r.Rows {
		ip := net.ParseIP(x.IP)
		// skip the firewall's own interfaces and anything that is not a LAN host (e.g. the ISP gateway on WAN)
		if x.Expired || x.Perm || x.MAC == "" || strings.Contains(x.MAC, "incomplete") || ip == nil || !isPrivate(ip) {
			continue
		}
		out = append(out, ArpEntry{IP: x.IP, MAC: strings.ToLower(x.MAC), Vendor: x.Vendor, Hostname: strings.TrimSuffix(x.Hostname, "."), Iface: x.Iface})
	}
	return out, nil
}

// MergeArp adds devices that only appear in the ARP table (static IPs)
// to the DHCP leases and returns the set of MACs currently present.
func MergeArp(leases []Lease, arp []ArpEntry) ([]Lease, map[string]bool) {
	present := map[string]bool{}
	have := map[string]bool{}
	for _, l := range leases {
		have[l.MAC] = true
	}
	for _, e := range arp {
		present[e.MAC] = true
		if !have[e.MAC] {
			have[e.MAC] = true
			leases = append(leases, Lease{IP: e.IP, MAC: e.MAC, Hostname: e.Hostname, Vendor: e.Vendor, Iface: e.Iface})
		}
	}
	return leases, present
}
