package main

// Third batch: exposure, live connections, logins, certificates, custom alert
// rules, pause internet, CrowdSec unban, GeoIP editing, services, interface
// health and DHCP pools, config diffs, monthly data use and limits.

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------- generic alias helpers (shared by block, pause and GeoIP) ----------

var aliasMu sync.Mutex // serialises read-modify-write of any alias

func (a *App) aliasUUID(ctx context.Context, name string) (string, error) {
	// OPNsense answers {"uuid": "..."} when the alias exists and [] when it does not
	var raw json.RawMessage
	if err := a.opn.Get(ctx, "/api/firewall/alias/get_alias_u_u_i_d/"+name, &raw); err != nil {
		return "", err
	}
	var r struct {
		UUID string `json:"uuid"`
	}
	if len(raw) > 0 && raw[0] == '{' {
		json.Unmarshal(raw, &r)
	}
	return r.UUID, nil
}

func (a *App) aliasContent(ctx context.Context, uuid string) ([]string, error) {
	var r struct {
		Alias struct {
			Content map[string]struct {
				Selected int `json:"selected"`
			} `json:"content"`
		} `json:"alias"`
	}
	if err := a.opn.Get(ctx, "/api/firewall/alias/get_item/"+uuid, &r); err != nil {
		return nil, err
	}
	var out []string
	for k, v := range r.Alias.Content {
		if v.Selected == 1 && k != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out, nil
}

// setAliasContent saves the alias and applies alias changes (not the whole filter).
func (a *App) setAliasContent(ctx context.Context, uuid string, content []string) error {
	sort.Strings(content)
	noteOwnWrite()
	var res struct {
		Result string `json:"result"`
	}
	body := map[string]any{"alias": map[string]any{"content": strings.Join(content, "\n")}}
	if err := a.opn.Post(ctx, "/api/firewall/alias/set_item/"+uuid, body, &res); err != nil {
		return err
	}
	if res.Result != "saved" {
		return fmt.Errorf("OPNsense did not save the alias (result: %s)", res.Result)
	}
	if err := a.opn.Post(ctx, "/api/firewall/alias/reconfigure", nil, nil); err != nil {
		return fmt.Errorf("saved, but applying failed: %v", err)
	}
	return nil
}

// ---------- own actions ----------

var ownMu sync.Mutex
var ownWrites []int64               // times (ms) fwdash itself changed the OPNsense config
var svcActions = map[string]int64{} // service key -> time (ms) of a start/stop/restart from fwdash

func noteOwnWrite() {
	ownMu.Lock()
	defer ownMu.Unlock()
	ownWrites = append(ownWrites, time.Now().UnixMilli())
	if len(ownWrites) > 100 {
		ownWrites = ownWrites[len(ownWrites)-100:]
	}
}

// ownChange: a config backup made within a minute after fwdash wrote to OPNsense.
func ownChange(ts int64) bool {
	ownMu.Lock()
	defer ownMu.Unlock()
	for _, w := range ownWrites {
		if ts >= w-5000 && ts <= w+60000 {
			return true
		}
	}
	return false
}

func (a *App) markSvcAction(key string) {
	ownMu.Lock()
	defer ownMu.Unlock()
	svcActions[key] = time.Now().UnixMilli()
}

func (a *App) recentSvcAction(key string) bool {
	ownMu.Lock()
	defer ownMu.Unlock()
	return time.Now().UnixMilli()-svcActions[key] < 3*60*1000
}

func (a *App) startMore(ctx context.Context) {
	a.loadMore()
	go a.every(ctx, "exposure", 5*time.Minute, a.pollExposure)
	go a.every(ctx, "logins", time.Minute, a.pollLogins)
	go a.every(ctx, "certificates", time.Hour, a.pollCerts)
	go a.every(ctx, "services", time.Minute, a.pollServices)
	go a.every(ctx, "interface health", time.Minute, a.pollIfHealth)
	go a.every(ctx, "pause expiry", 30*time.Second, a.expirePauses)
	go a.every(ctx, "pause schedules", 30*time.Second, a.applySchedules)
	go a.every(ctx, "data limits", 10*time.Minute, a.checkLimits)
}

// More holds the state for this batch, guarded by a.mu.
type More struct {
	Exposure  []Exposed          `json:"exposure"`
	Logins    []Login            `json:"logins"`
	Certs     []Cert             `json:"certs"`
	Services  []Service          `json:"services"`
	IfHealth  []IfHealth         `json:"ifHealth"`
	Pools     []Pool             `json:"pools"`
	Temps     []Temp             `json:"temps"`
	Paused    map[string]int64   `json:"paused"` // ip -> until (ms), 0 = until resumed
	Rules     []CustomRule       `json:"customRules"`
	Limits    map[string]float64 `json:"limits"`    // ip -> GB per month
	WgQuiet   map[string]bool    `json:"wgQuiet"`   // "tunnel/peer" -> no offline alert (phones, laptops)
	Watch     map[string]bool    `json:"watch"`     // mac -> notify when it goes offline / comes back
	Schedules []PauseSchedule    `json:"schedules"` // pause internet at set times
	SchedOn   map[string]int64   `json:"schedOn"`   // ip -> end (ms) of the schedule blocking it now
	SchedSkip map[string]int64   `json:"schedSkip"` // schedule id -> allowed until (ms), "allow until it ends"
}

func (a *App) loadMore() {
	m := &a.more
	m.Paused, m.Limits = map[string]int64{}, map[string]float64{}
	json.Unmarshal([]byte(a.st.Setting("paused")), &m.Paused)
	json.Unmarshal([]byte(a.st.Setting("customRules")), &m.Rules)
	json.Unmarshal([]byte(a.st.Setting("limits")), &m.Limits)
	json.Unmarshal([]byte(a.st.Setting("wgQuiet")), &m.WgQuiet)
	if m.WgQuiet == nil {
		m.WgQuiet = map[string]bool{}
	}
	json.Unmarshal([]byte(a.st.Setting("watch")), &m.Watch)
	json.Unmarshal([]byte(a.st.Setting("schedules")), &m.Schedules)
	json.Unmarshal([]byte(a.st.Setting("schedSkip")), &m.SchedSkip)
	if m.Watch == nil {
		m.Watch = map[string]bool{}
	}
	if m.SchedSkip == nil {
		m.SchedSkip = map[string]int64{}
	}
	m.SchedOn = map[string]int64{}
	// after a restart, check the alias once: a schedule may have ended while fwdash was down
	a.schedDirty = len(m.Schedules) > 0
	m.Schedules = append([]PauseSchedule{}, m.Schedules...)
	if m.Paused == nil {
		m.Paused = map[string]int64{}
	}
	if m.Limits == nil {
		m.Limits = map[string]float64{}
	}
	a.compileRules()
}

func (a *App) sendMore(kind string) {
	a.mu.RLock()
	m := a.more
	var v any
	switch kind {
	case "exposure":
		v = m.Exposure
	case "logins":
		v = m.Logins
	case "certs":
		v = m.Certs
	case "services":
		v = m.Services
	case "ifhealth":
		v = map[string]any{"ifs": m.IfHealth, "pools": m.Pools, "temps": m.Temps}
	case "paused":
		v = m.Paused
	case "customRules":
		v = m.Rules
	case "wgQuiet":
		v = m.WgQuiet
	case "watch":
		v = m.Watch
	case "schedules":
		v = map[string]any{"schedules": m.Schedules, "on": m.SchedOn, "skip": m.SchedSkip}
	case "limits":
		v = m.Limits
	}
	a.hub.Send(kind, v) // Send encodes v right away: keep the lock until then
	a.mu.RUnlock()
}

// ---------- 1. exposure: port forwards and open WAN rules ----------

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
	Packets int64  `json:"packets"` // rules only (pf has no NAT counters)
	States  int    `json:"states"`  // open connections now
	Blocked int64  `json:"blocked"` // blocked attempts on this port, 24 h
	Geo     string `json:"geo"`     // what GeoIP does to this traffic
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
			Port: s(x, "destination.port"), Source: src, Target: s(x, "target"), TPort: s(x, "local-port"), Enabled: s(x, "disabled") != "1"})
	}
	return out, nil
}

func (a *App) pollExposure(ctx context.Context) error {
	var fwd, rules json.RawMessage
	if err := a.opn.Get(ctx, "/api/firewall/d_nat/search_rule", &fwd); err != nil {
		return err
	}
	list, err := ParseForwards(fwd)
	if err != nil {
		return err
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
			if s(x, "action") != "pass" || s(x, "direction") == "out" || !strings.Contains(strings.ToUpper(ifc), "WAN") {
				continue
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
				Source: src, Target: s(x, "destination_net"), Enabled: s(x, "enabled") == "1"}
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
	a.more.Exposure = list
	a.mu.Unlock()
	a.sendMore("exposure")
	return nil
}

// ---------- 2. live connections (pf states) ----------

type Conn struct {
	ID       string `json:"id"`
	Proto    string `json:"proto"`
	Dir      string `json:"dir"`
	Src      string `json:"src"`
	Sport    string `json:"sport"`
	Dst      string `json:"dst"`
	Dport    string `json:"dport"`
	State    string `json:"state"`
	Age      string `json:"age"`
	BytesOut int64  `json:"bytesOut"` // from the initiator
	BytesIn  int64  `json:"bytesIn"`
	Rule     string `json:"rule"`
	NatAddr  string `json:"natAddr,omitempty"` // the address pf translated to (port forwards, redirects)
	CC       string `json:"cc,omitempty"`
	Org      string `json:"org,omitempty"`
	Host     string `json:"host,omitempty"`
}

var stateID = regexp.MustCompile(`^[0-9a-fA-F]{1,16}/[0-9a-fA-F]{1,8}$`)

func ParseStates(b []byte) ([]Conn, error) {
	var r struct {
		Rows []struct {
			ID    string  `json:"id"`
			Proto string  `json:"proto"`
			Dir   string  `json:"direction"`
			Src   string  `json:"src_addr"`
			Sport string  `json:"src_port"`
			Dst   string  `json:"dst_addr"`
			Dport string  `json:"dst_port"`
			State string  `json:"state"`
			Age   string  `json:"age"`
			Bytes []int64 `json:"bytes"`
			Descr string  `json:"descr"`
			Nat   *string `json:"nat_addr"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	out := []Conn{}
	for _, x := range r.Rows {
		c := Conn{ID: x.ID, Proto: strings.ToUpper(x.Proto), Dir: x.Dir, Src: x.Src, Sport: x.Sport, Dst: x.Dst, Dport: x.Dport, State: x.State, Age: x.Age, Rule: x.Descr}
		if x.Nat != nil {
			c.NatAddr = *x.Nat
		}
		if len(x.Bytes) == 2 {
			c.BytesOut, c.BytesIn = x.Bytes[0], x.Bytes[1]
		}
		out = append(out, c)
	}
	return out, nil
}

func (a *App) handleConns(w http.ResponseWriter, r *http.Request) {
	ip := net.ParseIP(r.URL.Query().Get("ip"))
	if ip == nil {
		jsonErr(w, 400, "invalid IP")
		return
	}
	ipS := ip.String()
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	var raw json.RawMessage
	if err := a.opn.Post(ctx, "/api/diagnostics/firewall/query_states", map[string]any{"current": 1, "rowCount": 1000, "searchPhrase": ipS}, &raw); err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	all, err := ParseStates(raw)
	if err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	// pf lists a forwarded/NATed connection twice (in on LAN, out on WAN): keep the LAN side
	out := []Conn{}
	for _, c := range all {
		if c.Src != ipS && c.Dst != ipS {
			continue
		}
		remote := c.Dst
		if c.Dst == ipS {
			remote = c.Src
		}
		if rip := net.ParseIP(remote); rip != nil && !isPrivate(rip) {
			g := a.geo.Lookup(remote)
			c.CC, c.Org = g.CC, g.Org
			if c.Host = a.domains.lookup(ipS, remote); c.Host == "" {
				c.Host = a.hosts.get(remote)
			}
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].BytesIn+out[i].BytesOut > out[j].BytesIn+out[j].BytesOut })
	writeJSON(w, map[string]any{"ip": ipS, "conns": out})
}

func (a *App) handleKillConn(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil || !stateID.MatchString(req.ID) {
		jsonErr(w, 400, "invalid connection id")
		return
	}
	var res struct {
		Result string `json:"result"`
	}
	if err := a.opn.Post(r.Context(), "/api/diagnostics/firewall/del_state/"+req.ID, nil, &res); err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	log.Printf("connection %s closed from fwdash", req.ID)
	writeJSON(w, map[string]any{"ok": true, "result": res.Result})
}

// ---------- 4. logins to the GUI / SSH ----------

type Login struct {
	TS       int64  `json:"ts"`
	User     string `json:"user"`
	Service  string `json:"service"`
	From     string `json:"from"`
	OK       bool   `json:"ok"`
	Fallback bool   `json:"fallback"` // failed method immediately followed by a success
}

var loginRe = regexp.MustCompile(`user (\S+) (authenticated successfully|failed authentication) for (\S+).* at (\S+)\s*$`)

func ParseLogins(b []byte) ([]Login, error) {
	var r struct {
		Rows []struct {
			TS   string `json:"timestamp"`
			Line string `json:"line"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	out := []Login{}
	for _, x := range r.Rows {
		m := loginRe.FindStringSubmatch(x.Line)
		if m == nil {
			continue
		}
		t, err := time.ParseInLocation("2006-01-02T15:04:05", x.TS, time.Local)
		if err != nil {
			continue
		}
		from := m[4]
		if from == "-" {
			from = "console/SSH"
		}
		out = append(out, Login{TS: t.UnixMilli(), User: m[1], Service: m[3], From: from, OK: m[2] == "authenticated successfully"})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TS > out[j].TS })
	// OPNsense tries TOTP first, so each normal password login logs a failure
	// right before the success: mark those so they do not look like attacks.
	for i := range out {
		if out[i].OK {
			continue
		}
		for j := range out {
			if out[j].OK && out[j].User == out[i].User && out[j].Service == out[i].Service && out[j].From == out[i].From &&
				out[j].TS >= out[i].TS && out[j].TS-out[i].TS <= 10000 {
				out[i].Fallback = true
				break
			}
		}
	}
	return out, nil
}

func (a *App) pollLogins(ctx context.Context) error {
	var raw json.RawMessage
	if err := a.opn.Post(ctx, "/api/diagnostics/log/core/audit", map[string]any{"current": 1, "rowCount": 300, "searchPhrase": "authenticat"}, &raw); err != nil {
		return err
	}
	list, err := ParseLogins(raw)
	if err != nil {
		return err
	}
	if len(list) > 100 {
		list = list[:100]
	}
	last, _ := strconv.ParseInt(a.st.Setting("lastLoginTS"), 10, 64)
	a.mu.Lock()
	a.more.Logins = list
	a.mu.Unlock()
	a.sendMore("logins")
	if len(list) == 0 {
		return nil
	}
	known := a.knownLogins()
	if len(known) == 0 { // learn what is usual from the logins already judged
		for _, l := range list {
			if l.OK && (last == 0 || l.TS <= last) {
				known.add(l)
			}
		}
		a.saveKnownLogins(known)
	}
	if last == 0 { // first run: remember, do not notify about old logins
		a.st.SetSetting("lastLoginTS", strconv.FormatInt(list[0].TS, 10))
		return nil
	}
	// only judge entries older than 15 s, so a TOTP fallback has had time to be followed by its success
	cut := time.Now().Add(-15 * time.Second).UnixMilli()
	newest := last
	for _, l := range list {
		if l.TS <= last || l.TS > cut {
			continue
		}
		newest = max(newest, l.TS)
		key := fmt.Sprintf("login:%d:%s:%s", l.TS, l.User, l.From)
		switch {
		case !l.OK && !l.Fallback:
			a.notif.Fire("login_failed", key, "Failed login to OPNsense", fmt.Sprintf("User %s failed to log in to %s from %s", l.User, l.Service, l.From), false)
		case l.OK:
			why := known.unusual(l)
			known.add(l)
			if why == "" && a.notif.Settings().LoginMode != "all" {
				continue // a usual login: only noted on the page
			}
			body := fmt.Sprintf("User %s logged in to %s from %s", l.User, l.Service, l.From)
			if why != "" {
				body += ".\nUnusual: " + why + "."
			}
			a.notif.Fire("login_success", key, "Login to OPNsense", body, why != "")
		}
	}
	a.saveKnownLogins(known)
	if newest > last {
		a.st.SetSetting("lastLoginTS", strconv.FormatInt(newest, 10))
	}
	return nil
}

// loginHabits remembers, per user, the services and addresses that user
// logs in with. A successful login is "unusual" when one of them is new or
// it happens at night (00:00-06:00).
type loginHabits map[string]map[string]bool // user -> "svc:WebGui", "from:1.2.3.4"

func (k loginHabits) add(l Login) {
	if k[l.User] == nil {
		k[l.User] = map[string]bool{}
	}
	k[l.User]["svc:"+l.Service] = true
	k[l.User]["from:"+l.From] = true
}

func (k loginHabits) unusual(l Login) string {
	var why []string
	switch {
	case k[l.User] == nil:
		why = append(why, "first login by this user")
	default:
		if !k[l.User]["svc:"+l.Service] {
			why = append(why, "first login by "+l.User+" to "+l.Service)
		}
		if !k[l.User]["from:"+l.From] {
			why = append(why, "first login by "+l.User+" from "+l.From)
		}
	}
	if h := time.UnixMilli(l.TS).Hour(); h < 6 {
		why = append(why, "at night ("+time.UnixMilli(l.TS).Format("15:04")+")")
	}
	return strings.Join(why, ", ")
}

func (a *App) knownLogins() loginHabits {
	k := loginHabits{}
	json.Unmarshal([]byte(a.st.Setting("loginHabits")), &k)
	return k
}

func (a *App) saveKnownLogins(k loginHabits) {
	if b, err := json.Marshal(k); err == nil {
		a.st.SetSetting("loginHabits", string(b))
	}
}

// ---------- 5. certificates ----------

type Cert struct {
	Name    string `json:"name"`
	CN      string `json:"cn"`
	Expires int64  `json:"expires"` // ms
	InUse   bool   `json:"inUse"`
	ACME    bool   `json:"acme"`
	AutoOn  bool   `json:"autoOn"`  // ACME auto-renew enabled
	RenewOK *bool  `json:"renewOk"` // last ACME renewal result, nil = unknown
	RenewAt int64  `json:"renewAt"`
}

func ParseCerts(trust, acme []byte) ([]Cert, error) {
	var t struct {
		Rows []struct {
			Ref   string `json:"refid"`
			Descr string `json:"descr"`
			CN    string `json:"commonname"`
			To    string `json:"valid_to"`
			InUse string `json:"in_use"`
		} `json:"rows"`
	}
	var ac struct {
		Rows []struct {
			Name    string `json:"name"`
			Enabled string `json:"enabled"`
			Ref     string `json:"certRefId"`
			Code    string `json:"statusCode"`
			At      string `json:"statusLastUpdate"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(trust, &t); err != nil {
		return nil, err
	}
	json.Unmarshal(acme, &ac) // ACME plugin may be missing
	acmeBy := map[string]int{}
	for i, x := range ac.Rows {
		acmeBy[x.Ref] = i
	}
	out := []Cert{}
	for _, x := range t.Rows {
		to, _ := strconv.ParseInt(x.To, 10, 64)
		c := Cert{Name: x.Descr, CN: x.CN, Expires: to * 1000, InUse: x.InUse == "1"}
		if i, ok := acmeBy[x.Ref]; ok {
			r := ac.Rows[i]
			c.ACME, c.AutoOn = true, r.Enabled == "1"
			if r.Code != "" {
				ok := r.Code == "200"
				c.RenewOK = &ok
			}
			at, _ := strconv.ParseInt(r.At, 10, 64)
			c.RenewAt = at * 1000
		}
		// only certificates that matter: in use, or renewed automatically
		if c.InUse || c.AutoOn {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Expires < out[j].Expires })
	return out, nil
}

func (a *App) pollCerts(ctx context.Context) error {
	var trust, acme json.RawMessage
	if err := a.opn.Get(ctx, "/api/trust/cert/search", &trust); err != nil {
		return err
	}
	a.opn.Get(ctx, "/api/acmeclient/certificates/search", &acme)
	list, err := ParseCerts(trust, acme)
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.more.Certs = list
	a.mu.Unlock()
	a.sendMore("certs")
	days := a.notif.Settings().CertDays
	for _, c := range list {
		left := time.Until(time.UnixMilli(c.Expires))
		// long-expired certificates that OPNsense still lists as referenced are
		// leftovers: show them on the page, but only alert around the expiry date
		if c.InUse && left < time.Duration(days)*24*time.Hour && left > -7*24*time.Hour {
			when := "expired"
			if left > 0 {
				when = fmt.Sprintf("expires in %d days (%s)", int(left.Hours()/24), time.UnixMilli(c.Expires).Format("2 Jan 2006"))
			}
			// one notification per certificate per day
			a.notif.Fire("cert_expiry", "cert:"+c.Name+":"+time.Now().Format("2006-01-02"), "Certificate "+when, c.Name+" ("+c.CN+") "+when, false)
		}
		if c.AutoOn && c.RenewOK != nil && !*c.RenewOK {
			a.notif.Fire("cert_expiry", "certrenew:"+c.Name+":"+time.Now().Format("2006-01-02"), "Certificate renewal failed",
				fmt.Sprintf("The last automatic renewal of %s failed. It expires on %s.", c.Name, time.UnixMilli(c.Expires).Format("2 Jan 2006")), false)
		}
	}
	return nil
}

// ---------- 10. services ----------

type Service struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Desc    string `json:"desc"`
	Running bool   `json:"running"`
	Locked  bool   `json:"locked"`
}

func ParseServices(b []byte) ([]Service, error) {
	var r struct {
		Rows []struct {
			ID      string `json:"id"`
			Name    string `json:"name"`
			Desc    string `json:"description"`
			Running int    `json:"running"`
			Locked  int    `json:"locked"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	out := []Service{}
	for _, x := range r.Rows {
		out = append(out, Service{ID: x.ID, Name: x.Name, Desc: x.Desc, Running: x.Running == 1, Locked: x.Locked == 1})
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Desc) < strings.ToLower(out[j].Desc) })
	return out, nil
}

func (a *App) pollServices(ctx context.Context) error {
	var raw json.RawMessage
	if err := a.opn.Get(ctx, "/api/core/service/search", &raw); err != nil {
		return err
	}
	list, err := ParseServices(raw)
	if err != nil {
		return err
	}
	a.mu.Lock()
	old := a.more.Services
	a.more.Services = list
	a.mu.Unlock()
	a.sendMore("services")
	if len(old) > 0 {
		was := map[string]bool{}
		for _, s := range old {
			was[s.Name+"|"+s.ID] = s.Running
		}
		for _, s := range list {
			if a.recentSvcAction(s.Name + "|" + s.ID) {
				continue // started, stopped or restarted from fwdash a moment ago
			}
			if up, ok := was[s.Name+"|"+s.ID]; ok && up && !s.Running {
				a.notif.Fire("service_down", "svc:"+s.Name+"|"+s.ID, "Service stopped: "+s.Desc, s.Desc+" ("+s.Name+") on OPNsense is no longer running", true)
			}
		}
	}
	return nil
}

var svcPart = regexp.MustCompile(`^[A-Za-z0-9._:-]+$`)

func (a *App) handleService(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		Name   string `json:"name"`
		ID     string `json:"id"`
		Action string `json:"action"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil {
		jsonErr(w, 400, "bad request")
		return
	}
	if req.Action != "restart" && req.Action != "start" && req.Action != "stop" {
		jsonErr(w, 400, "action must be start, stop or restart")
		return
	}
	// only services OPNsense lists as not locked
	a.mu.RLock()
	var svc *Service
	for i := range a.more.Services {
		if s := a.more.Services[i]; s.Name == req.Name && s.ID == req.ID {
			svc = &s
		}
	}
	a.mu.RUnlock()
	if svc == nil || svc.Locked {
		jsonErr(w, 400, "unknown or locked service")
		return
	}
	path := "/api/core/service/" + req.Action + "/" + req.Name
	// ids look like "dpinger/WAN_PPPOE"; the part after the name identifies the instance
	if rest := strings.TrimPrefix(req.ID, req.Name); rest != req.ID && strings.HasPrefix(rest, "/") {
		for _, p := range strings.Split(strings.Trim(rest, "/"), "/") {
			if !svcPart.MatchString(p) {
				jsonErr(w, 400, "invalid service id")
				return
			}
		}
		path += rest
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	a.markSvcAction(req.Name + "|" + req.ID)
	var res map[string]any
	if err := a.opn.Post(ctx, path, nil, &res); err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	log.Printf("service %s %s from fwdash", req.Action, req.ID)
	time.Sleep(2 * time.Second)
	a.pollServices(ctx)
	writeJSON(w, map[string]any{"ok": true, "result": res})
}

// ---------- 11. interface errors, DHCP pools, temperature ----------

type IfHealth struct {
	Name      string `json:"name"`
	Device    string `json:"device"`
	InErrors  int64  `json:"inErrors"`
	OutErrors int64  `json:"outErrors"`
	Drops     int64  `json:"drops"`
	Coll      int64  `json:"collisions"`
	// change over the last hour (first hour after start: since start)
	DInErrors  int64 `json:"dInErrors"`
	DOutErrors int64 `json:"dOutErrors"`
	DDrops     int64 `json:"dDrops"`
	Span       int64 `json:"span"` // seconds the deltas cover
}

type Pool struct {
	Name  string `json:"name"`
	Range string `json:"range"`
	Size  int    `json:"size"`
	Used  int    `json:"used"`
}

type Temp struct {
	Name string  `json:"name"`
	C    float64 `json:"c"`
}

var ifKey = regexp.MustCompile(`^\[([^\]]+)\] \(([^)]+)\) / ..:..:..:..:..:..$`)

func ParseIfStats(b []byte) ([]IfHealth, error) {
	var r struct {
		Statistics map[string]struct {
			Name   string `json:"name"`
			InErr  int64  `json:"received-errors"`
			OutErr int64  `json:"send-errors"`
			Drops  int64  `json:"dropped-packets"`
			Coll   int64  `json:"collisions"`
		} `json:"statistics"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	out := []IfHealth{}
	for k, v := range r.Statistics {
		m := ifKey.FindStringSubmatch(k) // one line per NIC: "[LAN] (em0) / mac"
		if m == nil {
			continue
		}
		out = append(out, IfHealth{Name: m[1], Device: m[2], InErrors: v.InErr, OutErrors: v.OutErr, Drops: v.Drops, Coll: v.Coll})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func ip4(s string) uint32 {
	ip := net.ParseIP(strings.TrimSpace(s)).To4()
	if ip == nil {
		return 0
	}
	return binary.BigEndian.Uint32(ip)
}

func ParsePools(b []byte) ([]Pool, error) {
	var r struct {
		Rows []struct {
			Subnet string `json:"subnet"`
			Pools  string `json:"pools"`
			Desc   string `json:"description"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	out := []Pool{}
	for _, x := range r.Rows {
		for _, rng := range strings.Split(x.Pools, "\n") {
			p := strings.SplitN(strings.TrimSpace(rng), "-", 2)
			if len(p) != 2 {
				continue
			}
			lo, hi := ip4(p[0]), ip4(p[1])
			if lo == 0 || hi < lo {
				continue
			}
			name := x.Desc
			if name == "" {
				name = x.Subnet
			}
			out = append(out, Pool{Name: name, Range: strings.TrimSpace(rng), Size: int(hi - lo + 1)})
		}
	}
	return out, nil
}

type ifSnap struct {
	at   time.Time
	vals map[string][3]int64
}

func (a *App) pollIfHealth(ctx context.Context) error {
	var st, subnets, temps json.RawMessage
	if err := a.opn.Get(ctx, "/api/diagnostics/interface/get_interface_statistics", &st); err != nil {
		return err
	}
	ifs, err := ParseIfStats(st)
	if err != nil {
		return err
	}
	// deltas against the oldest snapshot within the last hour
	now := time.Now()
	cur := ifSnap{at: now, vals: map[string][3]int64{}}
	for _, x := range ifs {
		cur.vals[x.Device] = [3]int64{x.InErrors, x.OutErrors, x.Drops}
	}
	a.ifSnaps = append(a.ifSnaps, cur)
	for len(a.ifSnaps) > 1 && now.Sub(a.ifSnaps[0].at) > time.Hour {
		a.ifSnaps = a.ifSnaps[1:]
	}
	base := a.ifSnaps[0]
	for i := range ifs {
		if v, ok := base.vals[ifs[i].Device]; ok {
			ifs[i].DInErrors, ifs[i].DOutErrors, ifs[i].DDrops = ifs[i].InErrors-v[0], ifs[i].OutErrors-v[1], ifs[i].Drops-v[2]
			ifs[i].Span = int64(now.Sub(base.at).Seconds())
		}
	}
	var pools []Pool
	if a.opn.Get(ctx, "/api/kea/dhcpv4/search_subnet", &subnets) == nil {
		pools, _ = ParsePools(subnets)
		a.mu.RLock()
		if len(a.leases) == 0 { // device list not loaded yet: keep the last numbers
			pools = a.more.Pools
			a.mu.RUnlock()
			goto temps
		}
		for i := range pools {
			p := strings.SplitN(pools[i].Range, "-", 2)
			lo, hi := ip4(p[0]), ip4(p[1])
			for _, l := range a.leases {
				if v := ip4(l.IP); v >= lo && v <= hi {
					pools[i].Used++
				}
			}
		}
		a.mu.RUnlock()
	}
temps:
	var tl []Temp
	if a.opn.Get(ctx, "/api/diagnostics/system/system_temperature", &temps) == nil {
		var raw []struct {
			Device string `json:"device"`
			Type   string `json:"type_translated"`
			T      string `json:"temperature"`
		}
		json.Unmarshal(temps, &raw)
		for _, t := range raw {
			c, err := strconv.ParseFloat(t.T, 64)
			if err == nil {
				name := t.Type
				if name == "" {
					name = t.Device
				}
				tl = append(tl, Temp{Name: name + " " + strings.TrimPrefix(t.Device, "hw.acpi.thermal."), C: c})
			}
		}
	}
	a.mu.Lock()
	a.more.IfHealth, a.more.Pools, a.more.Temps = ifs, pools, tl
	a.mu.Unlock()
	a.sendMore("ifhealth")
	for _, p := range pools {
		if p.Size > 0 && float64(p.Used)/float64(p.Size) >= 0.9 {
			a.notif.FireOnce("dhcp_pool", "pool:"+p.Name+":"+time.Now().Format("2006-01-02"), "DHCP pool almost full: "+p.Name,
				fmt.Sprintf("%d of %d addresses in %s (%s) are in use", p.Used, p.Size, p.Name, p.Range), false)
		}
	}
	return nil
}

// ---------- 12. config diff ----------

var backupID = regexp.MustCompile(`^config-[0-9]+(\.[0-9]+)?\.xml$`)

func (a *App) handleConfigDiff(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if !backupID.MatchString(id) {
		jsonErr(w, 400, "invalid backup id")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	var raw json.RawMessage
	if err := a.opn.Get(ctx, "/api/core/backup/backups/this", &raw); err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	list, _ := ParseBackups(raw)
	prev := ""
	for i, c := range list { // newest first: the previous version is the next entry
		if c.ID == id && i+1 < len(list) {
			prev = list[i+1].ID
		}
	}
	if prev == "" || !backupID.MatchString(prev) {
		writeJSON(w, map[string]any{"lines": []string{}, "note": "No older version to compare with."})
		return
	}
	var d struct {
		Items []string `json:"items"`
	}
	// diff(host, new, old) runs "diff -u old new"
	if err := a.opn.Get(ctx, "/api/core/backup/diff/this/"+id+"/"+prev, &d); err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	lines := make([]string, 0, len(d.Items))
	for _, l := range d.Items {
		lines = append(lines, htmlUnescape(l))
	}
	writeJSON(w, map[string]any{"lines": redactDiff(lines), "id": id, "prev": prev})
}

func htmlUnescape(s string) string {
	return strings.NewReplacer("&lt;", "<", "&gt;", ">", "&quot;", `"`, "&#039;", "'", "&#39;", "'", "&amp;", "&").Replace(s)
}

// redactDiff hides secrets that config.xml keeps (keys, passwords, hashes,
// 2FA seeds, pre-shared keys, SNMP communities, ...). It errs on the side of
// hiding too much: a tag whose name contains any of the words below has its
// value replaced, also when the value runs over several lines.
var secretTag = regexp.MustCompile(`(?i)<([a-z0-9_.:-]*(?:pass|pw|secret|psk|shared|prv|priv|key|token|hash|seed|otp|tls|community|crt|cert|ca|csr|auth|salt|cookie|sig)[a-z0-9_.:-]*)(?:\s[^>]*)?>`)

const hidden = "••••••"

func redactDiff(lines []string) []string {
	open := "" // a secret tag whose value continues on the next lines
	for i, l := range lines {
		prefix, body := "", l
		if l != "" && (l[0] == '+' || l[0] == '-' || l[0] == ' ') {
			prefix, body = l[:1], l[1:]
		}
		var out strings.Builder
		for body != "" {
			if open != "" {
				end := strings.Index(strings.ToLower(body), "</"+open)
				if end < 0 { // the rest of this line is still the secret
					if strings.TrimSpace(body) != "" {
						out.WriteString(hidden)
					}
					break
				}
				if strings.TrimSpace(body[:end]) != "" {
					out.WriteString(hidden)
				}
				body = body[end:]
				open = ""
				continue
			}
			m := secretTag.FindStringSubmatchIndex(body)
			if m == nil {
				out.WriteString(body)
				break
			}
			out.WriteString(body[:m[1]])
			if !strings.HasSuffix(body[:m[1]], "/>") { // <key/> is empty
				open = strings.ToLower(body[m[2]:m[3]])
			}
			body = body[m[1]:]
		}
		lines[i] = prefix + out.String()
	}
	return lines
}

// ---------- 13. monthly data use and limits ----------

func (a *App) handleMonthly(w http.ResponseWriter, r *http.Request) {
	month := r.URL.Query().Get("month")
	start, err := time.ParseInLocation("2006-01", month, time.Local)
	if err != nil {
		now := time.Now()
		start = time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.Local)
	}
	end := start.AddDate(0, 1, 0)
	rows, err := a.st.db.QueryContext(r.Context(), `SELECT ip, SUM(down), SUM(up) FROM client_daily WHERE day>=? AND day<? GROUP BY ip ORDER BY SUM(down)+SUM(up) DESC`,
		start.Format("2006-01-02"), end.Format("2006-01-02"))
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	names := a.displayNames()
	type row struct {
		IP    string  `json:"ip"`
		Name  string  `json:"name"`
		Down  int64   `json:"down"`
		Up    int64   `json:"up"`
		Limit float64 `json:"limit"`
	}
	a.mu.RLock()
	limits := map[string]float64{}
	for k, v := range a.more.Limits {
		limits[k] = v
	}
	a.mu.RUnlock()
	out := []row{}
	for rows.Next() {
		var x row
		rows.Scan(&x.IP, &x.Down, &x.Up)
		x.Name, x.Limit = names[x.IP], limits[x.IP]
		out = append(out, x)
	}
	var first string
	a.st.db.QueryRowContext(r.Context(), `SELECT MIN(day) FROM client_daily`).Scan(&first)
	writeJSON(w, map[string]any{"month": start.Format("2006-01"), "rows": out, "since": first})
}

func (a *App) handleLimit(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		IP string  `json:"ip"`
		GB float64 `json:"gb"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil || net.ParseIP(req.IP) == nil || req.GB < 0 || req.GB > 1e6 {
		jsonErr(w, 400, "give an IP and a limit in GB (0 removes it)")
		return
	}
	a.mu.Lock()
	if req.GB == 0 {
		delete(a.more.Limits, req.IP)
	} else {
		a.more.Limits[req.IP] = req.GB
	}
	b, _ := json.Marshal(a.more.Limits)
	a.mu.Unlock()
	a.st.SetSetting("limits", string(b))
	a.sendMore("limits")
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *App) checkLimits(ctx context.Context) error {
	a.mu.RLock()
	limits := map[string]float64{}
	for k, v := range a.more.Limits {
		limits[k] = v
	}
	a.mu.RUnlock()
	if len(limits) == 0 {
		return nil
	}
	now := time.Now()
	month := now.Format("2006-01")
	start := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.Local).Format("2006-01-02")
	names := a.displayNames()
	for ip, gb := range limits {
		var used int64
		a.st.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(down+up),0) FROM client_daily WHERE ip=? AND day>=?`, ip, start).Scan(&used)
		name := names[ip]
		if name == "" {
			name = ip
		}
		pct := float64(used) / (gb * 1e9) * 100
		for _, step := range []float64{80, 100} {
			if pct >= step {
				// the key includes the month, so each step fires once per month
				a.notif.FireOnce("data_limit", fmt.Sprintf("limit:%s:%s:%.0f", ip, month, step), fmt.Sprintf("%s used %.0f%% of its monthly data", name, step),
					fmt.Sprintf("%s (%s) has used %s of its %.0f GB limit this month", name, ip, fmtBytes(used), gb), false)
			}
		}
	}
	return nil
}

// ---------- custom alert rules ----------

type CustomRule struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	On      string `json:"on"`     // "fw" (firewall log) or "flow" (live device traffic)
	Src     string `json:"src"`    // IP or CIDR, empty = any
	Dst     string `json:"dst"`    // IP or CIDR, empty = any
	Port    int    `json:"port"`   // destination port, fw only
	CC      string `json:"cc"`     // remote country
	Action  string `json:"action"` // fw only: any / block / pass
	Iface   string `json:"iface"`  // fw only
	Urgent  bool   `json:"urgent"`
	src     *net.IPNet
	dst     *net.IPNet
}

func parseNet(s string) (*net.IPNet, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if !strings.Contains(s, "/") {
		ip := net.ParseIP(s)
		if ip == nil {
			return nil, fmt.Errorf("%q is not an IP address or network", s)
		}
		bits := 32
		if ip.To4() == nil {
			bits = 128
		}
		return &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}, nil
	}
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		return nil, fmt.Errorf("%q is not an IP address or network", s)
	}
	return n, nil
}

func (a *App) compileRules() {
	for i := range a.more.Rules {
		r := &a.more.Rules[i]
		r.src, _ = parseNet(r.Src)
		r.dst, _ = parseNet(r.Dst)
	}
}

func inNet(n *net.IPNet, ip string) bool {
	if n == nil {
		return true
	}
	p := net.ParseIP(ip)
	return p != nil && n.Contains(p)
}

func (a *App) matchCustomFw(e FwEvent) {
	a.mu.RLock()
	rules := a.more.Rules
	a.mu.RUnlock()
	for _, r := range rules {
		if !r.Enabled || r.On != "fw" || !inNet(r.src, e.Src) || !inNet(r.dst, e.Dst) ||
			(r.Port > 0 && e.Dport != r.Port) || (r.CC != "" && !strings.EqualFold(r.CC, e.CC)) ||
			(r.Action != "" && r.Action != "any" && r.Action != e.Action) || (r.Iface != "" && !strings.EqualFold(r.Iface, e.Iface)) {
			continue
		}
		port := ""
		if e.Dport > 0 {
			port = ":" + strconv.Itoa(e.Dport)
		}
		a.notif.Fire("custom_rule", "rule:"+r.ID, "Alert rule: "+r.Name,
			fmt.Sprintf("%s %s %s → %s%s on %s (%s)", strings.ToUpper(e.Action), e.Proto, e.Src, e.Dst, port, e.Iface, e.Rule), r.Urgent)
	}
}

func (a *App) matchCustomFlows(talkers []Talker) {
	a.mu.RLock()
	rules := a.more.Rules
	a.mu.RUnlock()
	for _, r := range rules {
		if !r.Enabled || r.On != "flow" {
			continue
		}
		for _, t := range talkers {
			if !inNet(r.src, t.IP) {
				continue
			}
			for _, p := range t.Peers {
				if !inNet(r.dst, p.Addr) || (r.CC != "" && !strings.EqualFold(r.CC, p.CC)) {
					continue
				}
				name := t.Name
				if name == "" {
					name = t.IP
				}
				host := p.Domain
				if host == "" {
					host = p.Host
				}
				a.notif.Fire("custom_rule", "rule:"+r.ID+":"+t.IP, "Alert rule: "+r.Name,
					fmt.Sprintf("%s (%s) is talking to %s %s %s (%s)", name, t.IP, p.Addr, host, p.CC, fmtBps(p.Bps)), r.Urgent)
			}
		}
	}
}

func fmtBps(b int64) string {
	f := float64(b)
	for _, u := range []string{"bps", "kbps", "Mbps", "Gbps"} {
		if f < 1000 || u == "Gbps" {
			return fmt.Sprintf("%.0f %s", f, u)
		}
		f /= 1000
	}
	return ""
}

func (a *App) handleCustomRules(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		a.mu.RLock()
		defer a.mu.RUnlock()
		if a.more.Rules == nil {
			writeJSON(w, []CustomRule{})
			return
		}
		writeJSON(w, a.more.Rules)
		return
	}
	if r.Method != "POST" {
		jsonErr(w, 405, "GET or POST")
		return
	}
	var rules []CustomRule
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&rules); err != nil || len(rules) > 100 {
		jsonErr(w, 400, "bad request")
		return
	}
	for i := range rules {
		x := &rules[i]
		x.Name = strings.TrimSpace(x.Name)
		if x.Name == "" || len(x.Name) > 80 {
			return400(w, fmt.Sprintf("rule %d needs a name (max 80 characters)", i+1))
			return
		}
		if x.On != "flow" {
			x.On = "fw"
		}
		var err error
		if x.src, err = parseNet(x.Src); err != nil {
			return400(w, x.Name+": source "+err.Error())
			return
		}
		if x.dst, err = parseNet(x.Dst); err != nil {
			return400(w, x.Name+": destination "+err.Error())
			return
		}
		x.CC = strings.ToUpper(strings.TrimSpace(x.CC))
		if x.CC != "" && !regexp.MustCompile(`^[A-Z]{2}$`).MatchString(x.CC) {
			return400(w, x.Name+": country must be a 2-letter code like CN")
			return
		}
		if x.Port < 0 || x.Port > 65535 {
			return400(w, x.Name+": port must be 0-65535")
			return
		}
		if x.Src == "" && x.Dst == "" && x.Port == 0 && x.CC == "" && x.Iface == "" && (x.Action == "" || x.Action == "any") {
			return400(w, x.Name+": add at least one condition, or it would fire on everything")
			return
		}
		if x.ID == "" {
			x.ID = strconv.FormatInt(time.Now().UnixNano(), 36) + strconv.Itoa(i)
		}
	}
	b, _ := json.Marshal(rules)
	if err := a.st.SetSetting("customRules", string(b)); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	a.mu.Lock()
	a.more.Rules = rules
	a.mu.Unlock()
	a.sendMore("customRules")
	writeJSON(w, map[string]bool{"ok": true})
}

func return400(w http.ResponseWriter, msg string) { jsonErr(w, 400, msg) }

// ---------- 7. pause internet for a device ----------

const pauseAlias, lanNetsAlias, pauseRuleDesc = "fwdash_paused", "fwdash_lan_nets", "fwdash: paused devices (no internet)"

type pauseSetup struct {
	Ready     bool     `json:"ready"`
	Alias     bool     `json:"alias"`
	NetsAlias bool     `json:"netsAlias"`
	Rule      bool     `json:"rule"`
	Ifaces    []string `json:"ifaces"` // interface ids, e.g. lan, opt2
	IfNames   []string `json:"ifNames"`
}

// pauseStatus checks what exists in OPNsense and which interfaces the rule should cover.
func (a *App) pauseStatus(ctx context.Context) (pauseSetup, error) {
	var ps pauseSetup
	u1, err := a.aliasUUID(ctx, pauseAlias)
	if err != nil {
		return ps, err
	}
	u2, _ := a.aliasUUID(ctx, lanNetsAlias)
	ps.Alias, ps.NetsAlias = u1 != "", u2 != ""
	var r struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := a.opn.Get(ctx, "/api/firewall/filter/search_rule", &r); err != nil {
		return ps, err
	}
	// map interface names (LAN, IOT, LXC) to ids (lan, opt2, ...) from single-interface rules
	idOf := map[string]string{}
	for _, x := range r.Rows {
		id, _ := x["interface"].(string)
		name, _ := x["%interface"].(string)
		if id != "" && !strings.Contains(id, ",") && name != "" {
			idOf[strings.ToUpper(name)] = id
		}
		if d, _ := x["description"].(string); d == pauseRuleDesc {
			ps.Rule = true
		}
	}
	a.mu.RLock()
	seen := map[string]bool{}
	for _, l := range a.leases {
		n := strings.ToUpper(l.Iface)
		if id, ok := idOf[n]; ok && !seen[id] && l.Iface != "" {
			seen[id] = true
			ps.Ifaces = append(ps.Ifaces, id)
			ps.IfNames = append(ps.IfNames, l.Iface)
		}
	}
	a.mu.RUnlock()
	ps.Ready = ps.Alias && ps.NetsAlias && ps.Rule
	return ps, nil
}

func (a *App) handlePauseSetup(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	ps, err := a.pauseStatus(ctx)
	if err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	if r.Method != "POST" {
		writeJSON(w, ps)
		return
	}
	if ps.Ready {
		writeJSON(w, ps)
		return
	}
	if len(ps.Ifaces) == 0 {
		jsonErr(w, 400, "could not work out the internal interfaces yet; try again in a minute")
		return
	}
	aliasMu.Lock()
	defer aliasMu.Unlock()
	noteOwnWrite()
	add := func(name, typ, content, desc string) error {
		var res struct {
			Result      string         `json:"result"`
			Validations map[string]any `json:"validations"`
		}
		body := map[string]any{"alias": map[string]any{"enabled": "1", "name": name, "type": typ, "content": content, "description": desc}}
		if err := a.opn.Post(ctx, "/api/firewall/alias/add_item", body, &res); err != nil {
			return err
		}
		if res.Result != "saved" {
			return fmt.Errorf("OPNsense refused alias %s: %v", name, res.Validations)
		}
		return nil
	}
	if !ps.Alias {
		if err := add(pauseAlias, "host", "", "Devices paused by fwdash (no internet access)"); err != nil {
			jsonErr(w, 502, err.Error())
			return
		}
	}
	if !ps.NetsAlias {
		if err := add(lanNetsAlias, "network", "10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16", "Private networks (used by fwdash pause rule)"); err != nil {
			jsonErr(w, 502, err.Error())
			return
		}
	}
	if err := a.opn.Post(ctx, "/api/firewall/alias/reconfigure", nil, nil); err != nil {
		jsonErr(w, 502, "aliases saved, but applying failed: "+err.Error())
		return
	}
	if !ps.Rule {
		var res struct {
			Result      string         `json:"result"`
			Validations map[string]any `json:"validations"`
		}
		rule := map[string]any{"rule": map[string]any{
			"enabled": "1", "sequence": "1", "action": "block", "quick": "1",
			"interface": strings.Join(ps.Ifaces, ","), "direction": "in", "ipprotocol": "inet46", "protocol": "any",
			"source_net": pauseAlias, "source_not": "0",
			"destination_net": lanNetsAlias, "destination_not": "1", // everything except the local networks
			"log": "1", "description": pauseRuleDesc,
		}}
		if err := a.opn.Post(ctx, "/api/firewall/filter/add_rule", rule, &res); err != nil {
			jsonErr(w, 502, err.Error())
			return
		}
		if res.Result != "saved" {
			jsonErr(w, 502, fmt.Sprintf("OPNsense refused the rule: %v", res.Validations))
			return
		}
		if err := a.opn.Post(ctx, "/api/firewall/filter/apply", nil, nil); err != nil {
			jsonErr(w, 502, "rule saved, but applying failed: "+err.Error())
			return
		}
	}
	log.Printf("pause: created alias/rule on %v", ps.IfNames)
	ps, _ = a.pauseStatus(ctx)
	writeJSON(w, ps)
}

// setPaused rewrites the alias from a.more.Paused.
func (a *App) syncPauseAlias(ctx context.Context) error {
	uuid, err := a.aliasUUID(ctx, pauseAlias)
	if err != nil {
		return err
	}
	if uuid == "" {
		return fmt.Errorf("alias %s does not exist yet: set up pausing first", pauseAlias)
	}
	a.mu.RLock()
	var ips []string
	for ip := range a.more.Paused {
		ips = append(ips, ip)
	}
	for ip := range a.more.SchedOn { // paused by a schedule right now
		if _, dup := a.more.Paused[ip]; !dup {
			ips = append(ips, ip)
		}
	}
	b, _ := json.Marshal(a.more.Paused)
	a.mu.RUnlock()
	if err := a.setAliasContent(ctx, uuid, ips); err != nil {
		return err
	}
	a.st.SetSetting("paused", string(b))
	a.sendMore("paused")
	return nil
}

func (a *App) handlePause(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		IP      string `json:"ip"`
		Minutes int    `json:"minutes"` // 0 = until resumed
		Resume  bool   `json:"resume"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil {
		jsonErr(w, 400, "bad request")
		return
	}
	ip := net.ParseIP(req.IP)
	if ip == nil || !isPrivate(ip) || req.Minutes < 0 || req.Minutes > 7*24*60 {
		jsonErr(w, 400, "give a LAN IP and 0-10080 minutes")
		return
	}
	ipS := ip.String()
	a.mu.RLock()
	_, self := a.fwIPs[ipS]
	a.mu.RUnlock()
	if self {
		jsonErr(w, 400, "that is the firewall itself")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	aliasMu.Lock()
	defer aliasMu.Unlock()
	a.mu.Lock()
	if req.Resume {
		delete(a.more.Paused, ipS)
	} else if req.Minutes == 0 {
		a.more.Paused[ipS] = 0
	} else {
		a.more.Paused[ipS] = time.Now().Add(time.Duration(req.Minutes) * time.Minute).UnixMilli()
	}
	a.mu.Unlock()
	if err := a.syncPauseAlias(ctx); err != nil {
		a.loadPausedFromStore() // roll back the in-memory change
		jsonErr(w, 502, err.Error())
		return
	}
	if !req.Resume { // drop open connections so the pause takes effect immediately
		a.opn.Post(ctx, "/api/diagnostics/firewall/kill_states", map[string]string{"filter": ipS}, nil)
	}
	log.Printf("pause: %s %s", map[bool]string{true: "resumed", false: "paused"}[req.Resume], ipS)
	writeJSON(w, map[string]any{"ok": true})
}

func (a *App) loadPausedFromStore() {
	m := map[string]int64{}
	json.Unmarshal([]byte(a.st.Setting("paused")), &m)
	a.mu.Lock()
	a.more.Paused = m
	a.mu.Unlock()
}

func (a *App) expirePauses(ctx context.Context) error {
	now := time.Now().UnixMilli()
	a.mu.RLock()
	due := false
	for _, until := range a.more.Paused {
		if until > 0 && until <= now {
			due = true
		}
	}
	a.mu.RUnlock()
	if !due {
		return nil
	}
	aliasMu.Lock()
	defer aliasMu.Unlock()
	a.mu.Lock()
	for ip, until := range a.more.Paused {
		if until > 0 && until <= now {
			delete(a.more.Paused, ip)
			log.Printf("pause: %s expired", ip)
		}
	}
	a.mu.Unlock()
	if err := a.syncPauseAlias(ctx); err != nil {
		// keep them listed as paused (they still are, on the firewall) and retry in 30 s
		a.loadPausedFromStore()
		return err
	}
	return nil
}

// ---------- 8. CrowdSec unban ----------

func (a *App) handleUnban(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		ID int64 `json:"id"`
	}
	// the plugin passes the id to a shell command unchecked: only ever send a known numeric id
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil || req.ID <= 0 {
		jsonErr(w, 400, "invalid decision id")
		return
	}
	a.mu.RLock()
	known := false
	for _, b := range a.crowdsec.Bans {
		known = known || b.ID == req.ID
	}
	a.mu.RUnlock()
	if !known {
		jsonErr(w, 400, "no active ban with that id")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	var res struct {
		Result string `json:"result"`
	}
	if err := a.opn.Post(ctx, "/api/crowdsec/decisions/del/"+strconv.FormatInt(req.ID, 10), nil, &res); err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	log.Printf("crowdsec: decision %d deleted from fwdash (%s)", req.ID, res.Result)
	a.pollCrowdSec(ctx)
	writeJSON(w, map[string]any{"ok": res.Result == "deleted", "result": res.Result})
}

// ---------- 9. GeoIP allow/block from the map ----------

func (a *App) handleGeoEdit(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		CC    string `json:"cc"`
		Block bool   `json:"block"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil {
		jsonErr(w, 400, "bad request")
		return
	}
	cc := strings.ToUpper(req.CC)
	if !regexp.MustCompile(`^[A-Z]{2}$`).MatchString(cc) {
		jsonErr(w, 400, "invalid country code")
		return
	}
	a.mu.RLock()
	bl := a.blocked
	a.mu.RUnlock()
	if bl.Mode == "" || len(bl.Aliases) != 1 {
		jsonErr(w, 400, "editing needs exactly one GeoIP alias in a block rule")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	aliasMu.Lock()
	defer aliasMu.Unlock()
	uuid, err := a.aliasUUID(ctx, bl.Aliases[0])
	if err != nil || uuid == "" {
		jsonErr(w, 502, fmt.Sprintf("alias %s not found: %v", bl.Aliases[0], err))
		return
	}
	content, err := a.aliasContent(ctx, uuid)
	if err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	set := map[string]bool{}
	for _, c := range content {
		set[c] = true
	}
	// allow-list: the alias holds allowed countries; deny-list: blocked ones
	inAlias := !req.Block
	if bl.Mode == "deny" {
		inAlias = req.Block
	}
	if inAlias {
		set[cc] = true
	} else {
		delete(set, cc)
	}
	if bl.Mode == "allow" && len(set) == 0 {
		jsonErr(w, 400, "refusing to remove the last allowed country: that would block inbound traffic from everywhere")
		return
	}
	list := make([]string, 0, len(set))
	for c := range set {
		list = append(list, c)
	}
	if err := a.setAliasContent(ctx, uuid, list); err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	log.Printf("geoip: %s %s in alias %s", map[bool]string{true: "blocked", false: "allowed"}[req.Block], cc, bl.Aliases[0])
	a.pollBlocked(ctx)
	writeJSON(w, map[string]any{"ok": true})
}

func (a *App) moreRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/conns", a.handleConns)
	mux.HandleFunc("/api/wg/quiet", a.handleWgQuiet)
	mux.HandleFunc("/api/watch", a.handleWatch)
	mux.HandleFunc("/api/schedules", a.handleSchedules)
	mux.HandleFunc("/api/conns/kill", a.handleKillConn)
	mux.HandleFunc("/api/service", a.handleService)
	mux.HandleFunc("/api/config/diff", a.handleConfigDiff)
	mux.HandleFunc("/api/config/snapshots", a.handleSnapshots)
	mux.HandleFunc("/api/config/compare", a.handleCompare)
	mux.HandleFunc("/api/monthly", a.handleMonthly)
	mux.HandleFunc("/api/limit", a.handleLimit)
	mux.HandleFunc("/api/rules/custom", a.handleCustomRules)
	mux.HandleFunc("/api/pause/setup", a.handlePauseSetup)
	mux.HandleFunc("/api/pause", a.handlePause)
	mux.HandleFunc("/api/crowdsec/unban", a.handleUnban)
	mux.HandleFunc("/api/geoip", a.handleGeoEdit)
}

// ---------- WireGuard: peers without an offline alert ----------

// wgQuiet reports whether the offline alert is switched off for this peer.
func (a *App) wgQuiet(tunnel, name string) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.more.WgQuiet[tunnel+"/"+name]
}

func (a *App) handleWgQuiet(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		Tunnel string `json:"tunnel"`
		Name   string `json:"name"`
		Quiet  bool   `json:"quiet"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || req.Name == "" || len(req.Tunnel)+len(req.Name) > 200 {
		jsonErr(w, 400, "bad request")
		return
	}
	known := false
	a.mu.Lock()
	for _, p := range a.wg {
		if p.Tunnel == req.Tunnel && p.Name == req.Name {
			known = true
		}
	}
	key := req.Tunnel + "/" + req.Name
	if known || !req.Quiet { // switching back on also works for a peer that was removed
		if req.Quiet {
			a.more.WgQuiet[key] = true
		} else {
			delete(a.more.WgQuiet, key)
		}
	}
	b, _ := json.Marshal(a.more.WgQuiet)
	a.mu.Unlock()
	if !known && req.Quiet {
		jsonErr(w, 404, "unknown WireGuard peer")
		return
	}
	if err := a.st.SetSetting("wgQuiet", string(b)); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	a.sendMore("wgQuiet")
	writeJSON(w, map[string]bool{"ok": true})
}
