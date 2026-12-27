package main

// Working out what the rules of OPNsense do with one connection, for "Why is this
// blocked?" (why.go). It follows pf: the first quick rule that matches decides, and
// without one the last rule that matches. What cannot be known from here (a schedule, a
// tag, a list that could not be asked) is "maybe", and is told instead of guessed.

import (
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
)

type tri int

const (
	no tri = iota
	maybe
	yes
)

func triOf(b bool) tri {
	if b {
		return yes
	}
	return no
}

func (t tri) not() tri { return yes - t }

// either: yes when one of them is, and maybe before no.
func either(list []string, f func(string) tri) tri {
	out := no
	for _, x := range list {
		out = max(out, f(strings.TrimSpace(x)))
	}
	return out
}

// pfRule is a filter rule, or a port forward (then Target and TPort say where to).
type pfRule struct {
	Desc, Action, Ifs, Dir, IPv, Proto string
	Src, SPort, Dst, DPort             string
	SrcNot, DstNot, IfNot, Quick       bool
	Auto                               bool
	ICMP, Gateway                      string
	Cond                               string // a condition that cannot be checked from here
	Target, TPort                      string
	NoRdr, Pass                        bool
}

func (r pfRule) blocks() bool { return r.Action == "block" || r.Action == "reject" }

func ruleRows(b []byte) ([]map[string]any, func(map[string]any, string) string, error) {
	var r struct {
		Rows []map[string]any `json:"rows"`
	}
	text := func(m map[string]any, k string) string {
		switch v := m[k].(type) {
		case string:
			return v
		case bool:
			return map[bool]string{true: "1", false: "0"}[v]
		case float64:
			return strconv.FormatFloat(v, 'f', -1, 64)
		}
		return ""
	}
	err := json.Unmarshal(b, &r)
	return r.Rows, text, err
}

// ParsePfRules reads the filter rules that are on, in the order OPNsense uses them.
func ParsePfRules(b []byte) ([]pfRule, error) {
	rows, s, err := ruleRows(b)
	if err != nil {
		return nil, err
	}
	var out []pfRule
	for _, x := range rows {
		if s(x, "enabled") == "0" {
			continue
		}
		r := pfRule{Desc: s(x, "description"), Action: strings.ToLower(s(x, "action")), Ifs: s(x, "interface"), IfNot: s(x, "interfacenot") == "1",
			Dir: s(x, "direction"), IPv: s(x, "ipprotocol"), Proto: strings.ToLower(s(x, "protocol")), Src: s(x, "source_net"), SrcNot: s(x, "source_not") == "1", SPort: s(x, "source_port"),
			Dst: s(x, "destination_net"), DstNot: s(x, "destination_not") == "1", DPort: s(x, "destination_port"), Quick: s(x, "quick") != "0", Auto: s(x, "is_automatic") == "1",
			ICMP: s(x, "icmptype"), Gateway: s(x, "gateway")}
		if r.Action == "" {
			r.Action = "pass"
		}
		for k, t := range map[string]string{"sched": "it follows a schedule", "tagged": "it needs a tag", "received-on": "it depends on where the traffic came in", "os": "it depends on the system of the sender"} {
			if s(x, k) != "" {
				r.Cond = t
			}
		}
		out = append(out, r)
	}
	return out, nil
}

// ParseRedirects reads the port forwards that are on, the first match counts.
func ParseRedirects(b []byte) ([]pfRule, error) {
	rows, s, err := ruleRows(b)
	if err != nil {
		return nil, err
	}
	var out []pfRule
	for _, x := range rows {
		if s(x, "disabled") == "1" {
			continue
		}
		r := pfRule{Desc: s(x, "descr"), Ifs: s(x, "interface"), Dir: "in", IPv: s(x, "ipprotocol"), Proto: strings.ToLower(s(x, "protocol")), Src: s(x, "source.network"), SrcNot: s(x, "source.not") == "1", SPort: s(x, "source.port"),
			Dst: s(x, "destination.network"), DstNot: s(x, "destination.not") == "1", DPort: s(x, "destination.port"), Target: s(x, "target"), TPort: s(x, "local-port"),
			NoRdr: s(x, "nordr") == "1", Pass: s(x, "pass") == "1" || s(x, "pass") == "pass" || s(x, "associated-rule-id") == "pass"}
		if s(x, "tagged") != "" {
			r.Cond = "it needs a tag"
		}
		out = append(out, r)
	}
	return out, nil
}

// pfNet is what the names in the rules stand for.
type pfNet struct {
	names   map[string]string       // interface key -> its name (opt2 -> IOT)
	devs    map[string]string       // interface key -> device
	nets    map[string][]*net.IPNet // interface key -> its IPv4 networks
	addrs   map[string][]string     // interface key -> the firewall's own addresses there
	self    map[string]bool         // every address of the firewall
	groups  map[string][]string     // interface group -> interface keys
	aliases map[string]Alias        // by name
	in      map[string][]string     // address -> the aliases that hold it, as OPNsense says
	known   map[string]bool         // addresses that OPNsense was asked about
	routes  map[string][]*net.IPNet // interface key -> networks behind it, such as a site at the other end of a tunnel
	aim     net.IP                  // the device that was asked about: a port forward can lead there by a list of names
}

// packet is a new connection at one interface.
type packet struct {
	key, dir string // interface key; "in" or "out"
	src, dst net.IP
	proto    string // tcp, udp or icmp
	port     int
}

func (w *pfNet) iface(r pfRule, key string) tri {
	if strings.TrimSpace(r.Ifs) == "" {
		return yes
	}
	t := either(strings.Split(r.Ifs, ","), func(x string) tri {
		if x == key || strings.EqualFold(x, w.names[key]) || x == w.devs[key] || slices.Contains(w.groups[x], key) {
			return yes
		}
		if w.knows(x) {
			return no
		}
		return maybe
	})
	if r.IfNot {
		t = t.not()
	}
	return t
}

// knows: is this the name of an interface or a group?
func (w *pfNet) knows(x string) bool {
	if _, ok := w.groups[x]; ok || w.devs[x] != "" {
		return true
	}
	for k, d := range w.devs {
		if x == d || strings.EqualFold(x, w.names[k]) {
			return true
		}
	}
	return false
}

func (w *pfNet) addr(spec string, not bool, ip net.IP) tri {
	if spec = strings.TrimSpace(spec); spec == "" || spec == "any" {
		return yes
	}
	t := either(strings.Split(spec, ","), func(x string) tri { return w.holds(x, ip) })
	if not {
		t = t.not()
	}
	return t
}

// holds: does one name, address or network of a rule stand for this address?
func (w *pfNet) holds(x string, ip net.IP) tri {
	if p := net.ParseIP(x); p != nil {
		return triOf(p.Equal(ip))
	}
	if _, n, err := net.ParseCIDR(x); err == nil {
		return triOf(n.Contains(ip))
	}
	if x == "(self)" {
		return triOf(w.self[ip.String()])
	}
	base := strings.TrimSuffix(x, "ip")
	for key, dev := range w.devs {
		switch {
		case x == key || x == "("+dev+":network)" || x == dev+":network":
			for _, n := range w.nets[key] {
				if n.Contains(ip) {
					return yes
				}
			}
			if ip.To4() == nil {
				return maybe // the IPv6 networks are not known here
			}
			return no
		case base == key && x != key, x == dev:
			return triOf(slices.Contains(w.addrs[key], ip.String()))
		}
	}
	if !w.known[ip.String()] {
		return maybe
	}
	return triOf(slices.Contains(w.in[ip.String()], x))
}

var servicePorts = map[string]int{"ftp": 21, "ssh": 22, "telnet": 23, "smtp": 25, "domain": 53, "bootps": 67, "bootpc": 68, "tftp": 69, "http": 80, "pop3": 110, "ntp": 123, "imap": 143,
	"snmp": 161, "https": 443, "microsoft-ds": 445, "isakmp": 500, "submission": 587, "ldaps": 636, "domain-s": 853, "imaps": 993, "pop3s": 995, "openvpn": 1194, "l2tp": 1701, "pptp": 1723,
	"mysql": 3306, "ms-wbt-server": 3389, "sip": 5060, "postgresql": 5432}

// holdsPort: a number, a range, a name such as "https", or an alias with ports.
func (w *pfNet) holdsPort(spec string, port, depth int) tri {
	if spec = strings.TrimSpace(spec); spec == "" || spec == "any" {
		return yes
	}
	return either(strings.FieldsFunc(spec, func(r rune) bool { return r == ',' || r == '\n' }), func(x string) tri {
		if n, ok := servicePorts[strings.ToLower(x)]; ok {
			return triOf(n == port)
		}
		if x != "" && strings.Trim(x, "0123456789-:") == "" {
			return triOf(portIn(x, port))
		}
		al, ok := w.aliases[x]
		if !ok || al.Type != "port" || depth > 4 {
			return maybe
		}
		if strings.TrimSpace(al.Content) == "" {
			return no
		}
		return w.holdsPort(al.Content, port, depth+1)
	})
}

// senderPort is the kind of port a program connects from.
const senderPort = 50000

func (w *pfNet) match(r pfRule, p packet) tri {
	v6 := p.src.To4() == nil
	if (r.Dir == "in" || r.Dir == "out") && r.Dir != p.dir || r.IPv == "inet" && v6 || r.IPv == "inet6" && !v6 {
		return no
	}
	icmp := p.proto == "icmp"
	switch r.Proto {
	case "", "any":
	case "tcp/udp":
		if icmp {
			return no
		}
	case "icmp":
		if !icmp || v6 {
			return no
		}
	case "ipv6-icmp", "icmp6", "icmpv6":
		if !icmp || !v6 {
			return no
		}
	default:
		if r.Proto != p.proto {
			return no
		}
	}
	t := yes
	for _, f := range []func() tri{
		func() tri { return w.iface(r, p.key) },
		func() tri {
			if icmp {
				return triOf(r.ICMP == "" || strings.Contains(r.ICMP, "echoreq"))
			}
			return min(w.holdsPort(r.DPort, p.port, 0), w.holdsPort(r.SPort, senderPort, 0))
		},
		func() tri { return w.addr(r.Src, r.SrcNot, p.src) },
		func() tri { return w.addr(r.Dst, r.DstNot, p.dst) },
	} {
		if t = min(t, f()); t == no {
			return no
		}
	}
	if r.Cond != "" {
		t = maybe
	}
	return t
}

// decide gives the rule that decides, and the rules before it that could change that.
func (w *pfNet) decide(rules []pfRule, p packet) (by *pfRule, unsure []pfRule) {
	for i := range rules {
		switch w.match(rules[i], p) {
		case yes:
			by = &rules[i]
			if by.Quick {
				return by, differs(unsure, by)
			}
		case maybe:
			unsure = append(unsure, rules[i])
		}
	}
	return by, differs(unsure, by)
}

func differs(l []pfRule, by *pfRule) (out []pfRule) {
	for _, r := range l {
		if by == nil || r.blocks() != by.blocks() {
			out = append(out, r)
		}
	}
	return out
}

// redirect follows the port forwards: where the connection really goes.
func (w *pfNet) redirect(rules []pfRule, p packet) (packet, *pfRule, []pfRule) {
	var unsure []pfRule
	for i := range rules {
		r := &rules[i]
		switch w.match(*r, p) {
		case maybe:
			unsure = append(unsure, *r)
		case yes:
			if r.NoRdr {
				return p, nil, unsure
			}
			to := w.address(r.Target)
			if to == nil && w.aim != nil && w.holds(r.Target, w.aim) == yes {
				to = w.aim
			}
			if to == nil {
				return p, nil, append(unsure, *r)
			}
			p.dst = to
			if lo, _, _ := strings.Cut(strings.ReplaceAll(r.TPort, ":", "-"), "-"); lo != "" {
				if n, ok := w.portNumber(lo); ok {
					if from, _, rng := strings.Cut(strings.ReplaceAll(r.DPort, ":", "-"), "-"); rng { // a range moves along
						if f, ok := w.portNumber(from); ok {
							n += p.port - f
						}
					}
					p.port = n
				}
			}
			return p, r, unsure
		}
	}
	return p, nil, unsure
}

func (w *pfNet) portNumber(s string) (int, bool) {
	if n, ok := servicePorts[strings.ToLower(s)]; ok {
		return n, true
	}
	if al, ok := w.aliases[s]; ok {
		s = strings.TrimSpace(al.Content)
	}
	n, err := strconv.Atoi(s)
	return n, err == nil && n > 0 && n < 65536
}

// address is the one address a name in a port forward stands for.
func (w *pfNet) address(x string) net.IP {
	if ip := net.ParseIP(x); ip != nil {
		return ip
	}
	if key := strings.TrimSuffix(x, "ip"); key != x && len(w.addrs[key]) > 0 {
		return net.ParseIP(w.addrs[key][0])
	}
	if al, ok := w.aliases[x]; ok {
		return net.ParseIP(strings.TrimSpace(strings.Split(al.Content, "\n")[0]))
	}
	return nil
}

// keyOf is the interface an address is on: a network of your own, or "" for elsewhere.
// Of networks inside one another the smallest counts.
func (w *pfNet) keyOf(ip net.IP) string {
	best, bits := "", -1
	for _, m := range []map[string][]*net.IPNet{w.nets, w.routes} {
		for key, l := range m {
			for _, n := range l {
				if ones, _ := n.Mask.Size(); n.Contains(ip) && (ones > bits || ones == bits && key < best) {
					best, bits = key, ones
				}
			}
		}
		if best != "" {
			break
		}
	}
	return best
}

func (w *pfNet) label(r pfRule) string {
	if r.Desc != "" {
		return "“" + r.Desc + "”"
	}
	name := func(spec string, not bool) string {
		if spec == "" {
			spec = "any"
		}
		for key, n := range w.names {
			if spec == key {
				spec = n
			} else if spec == key+"ip" {
				spec = n + " address"
			}
		}
		if not {
			return "not " + spec
		}
		return spec
	}
	var ifs []string
	for _, k := range strings.Split(r.Ifs, ",") {
		if n := w.names[k]; n != "" {
			k = n
		}
		if k != "" {
			ifs = append(ifs, k)
		}
	}
	where := "on every interface"
	if len(ifs) > 0 {
		where = "on " + strings.Join(ifs, ", ")
	}
	port := ""
	if r.DPort != "" {
		port = " port " + r.DPort
	}
	return fmt.Sprintf("without a name, %s, from %s to %s%s", where, name(r.Src, r.SrcNot), name(r.Dst, r.DstNot), port)
}
