package main

// Second batch of features: CrowdSec, rule usage, firmware/config alerts,
// gateway history, per-device history and new-country alerts, remote host
// names, muted signatures, weekly summary.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------- parsers ----------

type CSBan struct {
	ID      int64  `json:"id"`
	IP      string `json:"ip"`
	Reason  string `json:"reason"`
	CC      string `json:"cc"`
	AS      string `json:"as"`
	Events  int    `json:"events"`
	Expires string `json:"expires"`
	Action  string `json:"action"`
}

type CSAlert struct {
	IP        string `json:"ip"`
	Reason    string `json:"reason"`
	CC        string `json:"cc"`
	AS        string `json:"as"`
	Created   int64  `json:"created"`
	Decisions string `json:"decisions"`
}

type CrowdSec struct {
	Running    bool      `json:"running"`
	Bans       []CSBan   `json:"bans"`
	Alerts     []CSAlert `json:"alerts"`
	Community  int64     `json:"community"`  // IPv4 blocklist size
	Community6 int64     `json:"community6"` // IPv6 blocklist size
	Updated    int64     `json:"updated"`
}

func stripScope(v string) string {
	if i := strings.IndexByte(v, ':'); i >= 0 && strings.EqualFold(v[:i], "ip") {
		return v[i+1:]
	}
	return v
}

func ParseCrowdSec(dec, alerts []byte) ([]CSBan, []CSAlert, error) {
	var d struct {
		Rows []struct {
			ID      int64  `json:"id"`
			Scope   string `json:"scope_value"`
			Reason  string `json:"reason"`
			Action  string `json:"action"`
			CC      string `json:"country"`
			AS      string `json:"as"`
			Events  int    `json:"events_count"`
			Expires string `json:"expiration"`
		} `json:"rows"`
	}
	var a struct {
		Rows []struct {
			Value     string `json:"value"`
			Reason    string `json:"reason"`
			CC        string `json:"country"`
			AS        string `json:"as"`
			Decisions string `json:"decisions"`
			Created   string `json:"created"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(dec, &d); err != nil {
		return nil, nil, err
	}
	if err := json.Unmarshal(alerts, &a); err != nil {
		return nil, nil, err
	}
	bans := []CSBan{}
	for _, x := range d.Rows {
		bans = append(bans, CSBan{ID: x.ID, IP: stripScope(x.Scope), Reason: x.Reason, CC: x.CC, AS: x.AS, Events: x.Events, Expires: x.Expires, Action: x.Action})
	}
	al := []CSAlert{}
	for _, x := range a.Rows {
		t, _ := time.Parse(time.RFC3339, x.Created)
		al = append(al, CSAlert{IP: stripScope(x.Value), Reason: x.Reason, CC: x.CC, AS: x.AS, Decisions: x.Decisions, Created: t.UnixMilli()})
	}
	sort.Slice(al, func(i, j int) bool { return al[i].Created > al[j].Created })
	return bans, al, nil
}

type RuleUse struct {
	UUID     string `json:"uuid"`
	Desc     string `json:"desc"`
	Iface    string `json:"iface"`
	Action   string `json:"action"`
	Enabled  bool   `json:"enabled"`
	HasStats bool   `json:"hasStats"`
	Packets  int64  `json:"packets"`
	Bytes    int64  `json:"bytes"`
	Evals    int64  `json:"evals"`
	States   int64  `json:"states"`
	Auto     bool   `json:"auto"`
}

// ParseRuleUse joins the rule list with pf counters (keyed by uuid without dashes).
func ParseRuleUse(rulesJSON, statsJSON []byte) ([]RuleUse, error) {
	var r struct {
		Rows []struct {
			UUID    string `json:"uuid"`
			Desc    string `json:"description"`
			Iface   string `json:"%interface"`
			IfRaw   any    `json:"interface"`
			Action  string `json:"action"`
			Enabled any    `json:"enabled"`
			Auto    any    `json:"is_automatic"`
		} `json:"rows"`
	}
	var s struct {
		Stats map[string]struct {
			Evals   int64 `json:"evaluations"`
			Packets int64 `json:"packets"`
			Bytes   int64 `json:"bytes"`
			States  int64 `json:"states"`
		} `json:"stats"`
	}
	if err := json.Unmarshal(rulesJSON, &r); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(statsJSON, &s); err != nil {
		return nil, err
	}
	truthy := func(v any) bool {
		switch x := v.(type) {
		case bool:
			return x
		case string:
			return x == "1" || x == "true"
		case float64:
			return x != 0
		}
		return false
	}
	out := []RuleUse{}
	for _, x := range r.Rows {
		u := RuleUse{UUID: x.UUID, Desc: x.Desc, Iface: x.Iface, Action: x.Action, Enabled: truthy(x.Enabled), Auto: truthy(x.Auto)}
		if u.Iface == "" {
			if s, ok := x.IfRaw.(string); ok {
				u.Iface = s
			}
		}
		st, ok := s.Stats[x.UUID]
		if !ok {
			st, ok = s.Stats[strings.ReplaceAll(x.UUID, "-", "")]
		}
		if ok {
			u.HasStats, u.Packets, u.Bytes, u.Evals, u.States = true, st.Packets, st.Bytes, st.Evals, st.States
		}
		out = append(out, u)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Packets > out[j].Packets })
	return out, nil
}

type ConfigChange struct {
	ID   string `json:"id"` // backup file name, for the diff
	TS   int64  `json:"ts"`
	Desc string `json:"desc"`
	User string `json:"user"`
}

func ParseBackups(b []byte) ([]ConfigChange, error) {
	var r struct {
		Items []struct {
			ID   string `json:"id"`
			Time string `json:"time"`
			Desc string `json:"description"`
			User string `json:"username"`
		} `json:"items"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	var out []ConfigChange
	for _, x := range r.Items {
		f, err := strconv.ParseFloat(x.Time, 64)
		if err != nil {
			continue
		}
		out = append(out, ConfigChange{ID: x.ID, TS: int64(f * 1000), Desc: prettyChange(strings.TrimSuffix(x.Desc, " made changes")), User: x.User})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TS > out[j].TS })
	return out, nil
}

type Firmware struct {
	Status        string  `json:"status"` // "update", "none", ...
	Message       string  `json:"message"`
	NeedsReboot   bool    `json:"needsReboot"`   // a reboot is pending now
	UpdateReboots bool    `json:"updateReboots"` // installing the update will reboot
	Major         string  `json:"major"`         // a major upgrade is available, e.g. "27.1"
	Version       string  `json:"version"`
	Checked       string  `json:"checked"`
	Packages      []FwPkg `json:"packages"`
}

// FwPkg is one package the pending update changes.
type FwPkg struct {
	Name string `json:"name"`
	Kind string `json:"kind"` // upgrade, new, reinstall, remove, downgrade
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
}

func ParseFirmware(b []byte) (Firmware, error) {
	var r struct {
		Status    string `json:"status"`
		Msg       string `json:"status_msg"`
		Reboot    string `json:"needs_reboot"`
		Checked   string `json:"last_check"`
		UpdReboot string `json:"upgrade_needs_reboot"`
		Major     string `json:"upgrade_major_version"`
		Product   struct {
			Version string `json:"product_version"`
		} `json:"product"`
		Upgrade   []rawPkg `json:"upgrade_packages"`
		New       []rawPkg `json:"new_packages"`
		Reinstall []rawPkg `json:"reinstall_packages"`
		Remove    []rawPkg `json:"remove_packages"`
		Downgrade []rawPkg `json:"downgrade_packages"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return Firmware{}, err
	}
	fw := Firmware{Status: r.Status, Message: r.Msg, NeedsReboot: r.Reboot == "1", Version: r.Product.Version, Checked: r.Checked,
		UpdateReboots: r.UpdReboot == "1", Major: r.Major, Packages: []FwPkg{}}
	add := func(kind string, list []rawPkg) {
		for _, p := range list {
			from, to := p.Current, p.New
			if to == "" {
				to = p.Version // new and reinstalled packages carry only "version"
			}
			if kind == "remove" {
				from, to = to, ""
			}
			fw.Packages = append(fw.Packages, FwPkg{Name: p.Name, Kind: kind, From: from, To: to})
		}
	}
	add("upgrade", r.Upgrade)
	add("downgrade", r.Downgrade)
	add("new", r.New)
	add("reinstall", r.Reinstall)
	add("remove", r.Remove)
	return fw, nil
}

type rawPkg struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Current string `json:"current_version"`
	New     string `json:"new_version"`
}

// UpdateText is the notification text: the summary, then one line per package.
func (fw Firmware) UpdateText() string {
	var b strings.Builder
	b.WriteString(fw.Message)
	const maxLines = 25
	for i, p := range fw.Packages {
		if i == maxLines {
			fmt.Fprintf(&b, "\n… and %d more", len(fw.Packages)-maxLines)
			break
		}
		switch p.Kind {
		case "upgrade", "downgrade":
			fmt.Fprintf(&b, "\n• %s %s → %s", p.Name, p.From, p.To)
		case "remove":
			fmt.Fprintf(&b, "\n• %s %s (removed)", p.Name, p.From)
		default:
			fmt.Fprintf(&b, "\n• %s %s (%s)", p.Name, p.To, p.Kind)
		}
	}
	if fw.UpdateReboots {
		b.WriteString("\nThe firewall reboots during this update.")
	}
	if fw.Major != "" {
		b.WriteString("\nA major upgrade to " + fw.Major + " is also available.")
	}
	return b.String()
}

// ---------- remote host names (PTR), cached ----------

type hostCache struct {
	mu      sync.Mutex
	names   map[string]string
	tried   map[string]int64
	pending chan string
}

func newHostCache() *hostCache {
	return &hostCache{names: map[string]string{}, tried: map[string]int64{}, pending: make(chan string, 2000)}
}

func (h *hostCache) get(ip string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	n, ok := h.names[ip]
	if !ok && time.Now().Unix()-h.tried[ip] > 6*3600 {
		h.tried[ip] = time.Now().Unix()
		select {
		case h.pending <- ip:
		default:
		}
	}
	return n
}

func (h *hostCache) run(ctx context.Context) {
	for i := 0; i < 6; i++ {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case ip := <-h.pending:
					c, cancel := context.WithTimeout(ctx, 3*time.Second)
					names, err := net.DefaultResolver.LookupAddr(c, ip)
					cancel()
					n := ""
					if err == nil && len(names) > 0 {
						n = strings.TrimSuffix(names[0], ".")
					}
					h.mu.Lock()
					h.names[ip] = n
					if len(h.names) > 50000 {
						h.names = map[string]string{}
						h.tried = map[string]int64{}
					}
					h.mu.Unlock()
				}
			}
		}()
	}
}

// ---------- pollers ----------

func (a *App) startExtras(ctx context.Context) {
	a.loadMuted()
	a.loadClientCountries()
	a.hosts.run(ctx)
	a.domains.run(ctx)
	go a.every(ctx, "dns queries", 20*time.Second, a.pollDNS)
	go a.every(ctx, "crowdsec", time.Minute, a.pollCrowdSec)
	go a.every(ctx, "rule usage", 5*time.Minute, a.pollRules)
	// cheap: reads the result of the last check OPNsense made, it does not start one
	go a.every(ctx, "firmware", 5*time.Minute, a.pollFirmware)
	go a.every(ctx, "config", time.Minute, a.pollConfig)
	go a.every(ctx, "weekly summary", 5*time.Minute, a.checkWeekly)
}

func (a *App) pollCrowdSec(ctx context.Context) error {
	var st struct {
		Status string `json:"status"`
	}
	if err := a.opn.Get(ctx, "/api/crowdsec/service/status", &st); err != nil {
		return err // plugin not installed: stay quiet after logging once a minute
	}
	var dec, al json.RawMessage
	if err := a.opn.Get(ctx, "/api/crowdsec/decisions/search", &dec); err != nil {
		return err
	}
	if err := a.opn.Get(ctx, "/api/crowdsec/alerts/search", &al); err != nil {
		return err
	}
	bans, alerts, err := ParseCrowdSec(dec, al)
	if err != nil {
		return err
	}
	if len(alerts) > 100 {
		alerts = alerts[:100]
	}
	count := func(alias string) int64 {
		var r struct {
			Total int64 `json:"total"`
		}
		a.opn.Post(ctx, "/api/firewall/alias_util/list/"+alias, map[string]any{"current": 1, "rowCount": 1}, &r)
		return r.Total
	}
	cs := CrowdSec{Running: st.Status == "running", Bans: bans, Alerts: alerts,
		Community: count("crowdsec_blocklists"), Community6: count("crowdsec6_blocklists"), Updated: time.Now().UnixMilli()}
	a.mu.Lock()
	old := a.crowdsec
	a.crowdsec = cs
	a.mu.Unlock()
	a.hub.Send("crowdsec", cs)
	if old.Updated > 0 {
		seen := map[string]bool{}
		for _, b := range old.Bans {
			seen[b.IP] = true
		}
		for _, b := range bans {
			if !seen[b.IP] {
				a.notif.Fire("crowdsec_ban", "cs:"+b.IP, "CrowdSec banned "+b.IP,
					fmt.Sprintf("%s (%s, %s) · %s · %d events · expires in %s", b.IP, b.CC, b.AS, b.Reason, b.Events, b.Expires), false)
			}
		}
	}
	return nil
}

func (a *App) pollRules(ctx context.Context) error {
	var rules, stats json.RawMessage
	if err := a.opn.Get(ctx, "/api/firewall/filter/search_rule", &rules); err != nil {
		return err
	}
	if err := a.opn.Get(ctx, "/api/firewall/filter_util/rule_stats", &stats); err != nil {
		return err
	}
	ru, err := ParseRuleUse(rules, stats)
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.rules = ru
	a.mu.Unlock()
	a.hub.Send("rules", ru)
	return nil
}

func (a *App) pollFirmware(ctx context.Context) error {
	var raw json.RawMessage
	if err := a.opn.Get(ctx, "/api/core/firmware/status", &raw); err != nil {
		return err
	}
	fw, err := ParseFirmware(raw)
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.firmware = fw
	if fw.Version != "" { // after an update, show the new version right away
		a.health.Version = "OPNsense " + fw.Version
	}
	a.mu.Unlock()
	a.hub.Send("firmware", fw)
	if fw.Status == "update" || fw.Status == "upgrade" {
		// the package list is part of what counts as "new": a different set of packages notifies again
		text := fw.UpdateText()
		if last := a.st.Setting("lastFirmwareMsg"); last != text {
			a.st.SetSetting("lastFirmwareMsg", text)
			title := "OPNsense update available"
			if fw.Version != "" {
				title += " (now " + fw.Version + ")"
			}
			a.notif.Fire("firmware_update", "fw:"+text, title, text, true) // urgent: red in Discord, high priority in ntfy
		}
	}
	return nil
}

func (a *App) pollConfig(ctx context.Context) error {
	var raw json.RawMessage
	if err := a.opn.Get(ctx, "/api/core/backup/backups/this", &raw); err != nil {
		return err
	}
	list, err := ParseBackups(raw)
	if err != nil || len(list) == 0 {
		return err
	}
	last, _ := strconv.ParseInt(a.st.Setting("lastConfigTS"), 10, 64)
	cfgs := list[:min(len(list), 20)]
	a.mu.Lock()
	a.configs = cfgs
	a.mu.Unlock()
	a.hub.Send("config", cfgs)
	dTitle, dBody, derr := a.snapshotAndDrift(ctx, list[0])
	if derr != nil {
		log.Printf("config snapshot: %v", derr)
	}
	if last == 0 {
		a.st.SetSetting("lastConfigTS", strconv.FormatInt(list[0].TS, 10))
		return nil
	}
	var fresh []ConfigChange
	for _, c := range list {
		if c.TS > last && !ownChange(c.TS) { // changes fwdash made itself are not news
			fresh = append(fresh, c)
		}
	}
	if len(fresh) == 0 {
		return nil
	}
	a.st.SetSetting("lastConfigTS", strconv.FormatInt(list[0].TS, 10))
	if dTitle != "" {
		a.notif.Fire("config_drift", "drift:"+strconv.FormatInt(fresh[0].TS, 10), dTitle, dBody, true)
		return nil
	}
	if len(fresh) > 3 {
		a.notif.Fire("config_change", "cfg:"+strconv.FormatInt(fresh[0].TS, 10), "OPNsense configuration changed",
			fmt.Sprintf("%d changes, latest by %s: %s", len(fresh), fresh[0].User, fresh[0].Desc), false)
		return nil
	}
	for _, c := range fresh {
		a.notif.Fire("config_change", "cfg:"+strconv.FormatInt(c.TS, 10), "OPNsense configuration changed",
			c.User+": "+c.Desc, false)
	}
	return nil
}

// ---------- gateway history (per minute) ----------

type gwAcc struct {
	delay, loss float64
	n, down     int
}

func (a *App) accGateways(gws []Gateway) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, g := range gws {
		acc := a.gwMin[g.Name]
		if acc == nil {
			acc = &gwAcc{}
			a.gwMin[g.Name] = acc
		}
		if g.Delay >= 0 {
			acc.delay += g.Delay
			acc.loss += max(g.Loss, 0)
			acc.n++
		}
		if !g.Online {
			acc.down++
		}
	}
}

// ---------- per-client destinations and new countries ----------

type peerAcc struct {
	bytes int64
	cc    string
}

// accPeers is called with a.mu held, from pollTop.
// It returns, per country the client never used before, the server that brought it.
func (a *App) accPeers(t *Talker, dt float64) (newCC []Peer) {
	for _, p := range t.Peers {
		if p.CC == "" || p.CC == "LAN" {
			continue
		}
		k := t.IP + "|" + p.Addr
		acc := a.peerMin[k]
		if acc == nil {
			acc = &peerAcc{cc: p.CC}
			a.peerMin[k] = acc
		}
		acc.bytes += int64(float64(p.Bps) * dt / 8)
		known := a.clientCC[t.IP]
		if known == nil {
			known = map[string]bool{}
			a.clientCC[t.IP] = known
		}
		if !known[p.CC] {
			known[p.CC] = true
			newCC = append(newCC, p)
		}
	}
	return
}

func (a *App) noteNewCountries(t Talker, peers []Peer) {
	now := time.Now().UnixMilli()
	for _, p := range peers {
		a.st.db.Exec(`INSERT OR IGNORE INTO client_cc VALUES(?,?,?)`, t.IP, p.CC, now)
	}
	a.mu.RLock()
	since, ok := a.clientSince[t.IP]
	a.mu.RUnlock()
	if !ok {
		a.mu.Lock()
		a.clientSince[t.IP] = now
		a.mu.Unlock()
		return
	}
	if now-since < 24*3600*1000 {
		return // still learning this device's normal countries
	}
	cfg := a.notif.Settings()
	if cfg.NewCountryScope != "all" && !strings.Contains(strings.ToUpper(t.Iface), "IOT") {
		return
	}
	name := t.Name
	if name == "" {
		name = t.IP
	}
	for _, p := range peers {
		a.notif.Fire("new_country", "ncc:"+t.IP+":"+p.CC, "New country for "+name+": "+countryName(p.CC),
			a.describeNewPeer(t, name, p), false)
	}
}

func (a *App) loadClientCountries() {
	rows, err := a.st.db.Query(`SELECT ip, cc, first_seen FROM client_cc`)
	if err != nil {
		return
	}
	defer rows.Close()
	a.mu.Lock()
	defer a.mu.Unlock()
	for rows.Next() {
		var ip, cc string
		var ts int64
		rows.Scan(&ip, &cc, &ts)
		if a.clientCC[ip] == nil {
			a.clientCC[ip] = map[string]bool{}
		}
		a.clientCC[ip][cc] = true
		if s, ok := a.clientSince[ip]; !ok || ts < s {
			a.clientSince[ip] = ts
		}
	}
}

// flushExtras writes per-minute gateway and peer rollups.
func (a *App) flushExtras(ts int64) {
	a.mu.Lock()
	gw, peers := a.gwMin, a.peerMin
	a.gwMin, a.peerMin = map[string]*gwAcc{}, map[string]*peerAcc{}
	a.mu.Unlock()
	tx, err := a.st.db.Begin()
	if err != nil {
		return
	}
	for name, g := range gw {
		d, l := -1.0, -1.0
		if g.n > 0 {
			d, l = g.delay/float64(g.n), g.loss/float64(g.n)
		}
		tx.Exec(`INSERT INTO gw VALUES(?,?,?,?,?)`, ts, name, d, l, g.down)
	}
	// keep the 15 biggest destinations per client per minute
	per := map[string][]struct {
		remote string
		p      *peerAcc
	}{}
	for k, p := range peers {
		i := strings.IndexByte(k, '|')
		per[k[:i]] = append(per[k[:i]], struct {
			remote string
			p      *peerAcc
		}{k[i+1:], p})
	}
	for client, list := range per {
		sort.Slice(list, func(i, j int) bool { return list[i].p.bytes > list[j].p.bytes })
		for i, x := range list {
			if i >= 15 || x.p.bytes <= 0 {
				break
			}
			tx.Exec(`INSERT INTO peers VALUES(?,?,?,?,?)`, ts, client, x.remote, x.p.cc, x.p.bytes)
		}
	}
	if err := tx.Commit(); err != nil {
		log.Printf("store extras: %v", err)
	}
}

// ---------- muted signatures ----------

func (a *App) loadMuted() {
	m := map[int]string{}
	if v := a.st.Setting("muted"); v != "" {
		json.Unmarshal([]byte(v), &m)
	}
	a.mu.Lock()
	a.muted = m
	a.mu.Unlock()
}

func (a *App) isMuted(sid int) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	_, ok := a.muted[sid]
	return ok
}

func (a *App) SetMuted(sid int, sig string, mute bool) error {
	a.mu.Lock()
	if mute {
		a.muted[sid] = sig
	} else {
		delete(a.muted, sid)
	}
	b, _ := json.Marshal(a.muted)
	m := map[int]string{}
	for k, v := range a.muted {
		m[k] = v
	}
	a.mu.Unlock()
	go a.recountThreats(context.Background())
	a.hub.Send("muted", m)
	return a.st.SetSetting("muted", string(b))
}

func (a *App) mutedSQL() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if len(a.muted) == 0 {
		return ""
	}
	ids := make([]string, 0, len(a.muted))
	for sid := range a.muted {
		ids = append(ids, strconv.Itoa(sid))
	}
	return " AND sid NOT IN (" + strings.Join(ids, ",") + ")"
}

// ---------- weekly summary ----------

func (a *App) checkWeekly(ctx context.Context) error {
	cfg := a.notif.Settings()
	if !cfg.Rules["weekly_summary"] {
		return nil
	}
	now := time.Now()
	if int(now.Weekday()) != cfg.WeeklyDay || now.Hour() < cfg.WeeklyHour {
		return nil
	}
	last, _ := strconv.ParseInt(a.st.Setting("lastWeekly"), 10, 64)
	if now.Sub(time.UnixMilli(last)) < 6*24*time.Hour {
		return nil
	}
	a.st.SetSetting("lastWeekly", strconv.FormatInt(now.UnixMilli(), 10))
	title, body := a.Summary(ctx, 7*24*time.Hour)
	a.notif.Fire("weekly_summary", "weekly:"+now.Format("2006-01-02"), title, body, false)
	return nil
}

// Summary builds a plain-text report over the given period.
func (a *App) Summary(ctx context.Context, d time.Duration) (string, string) {
	db := a.st.db
	since := time.Now().Add(-d).UnixMilli()
	var b strings.Builder
	var wanIn, wanOut, blocks, passes, threats, high int64
	db.QueryRowContext(ctx, `SELECT COALESCE(SUM(bin),0), COALESCE(SUM(bout),0) FROM traffic WHERE ts>=? AND iface='WAN'`, since).Scan(&wanIn, &wanOut)
	db.QueryRowContext(ctx, `SELECT COALESCE(SUM(action='block'),0), COALESCE(SUM(action='pass'),0) FROM fw WHERE ts>=?`, since).Scan(&blocks, &passes)
	db.QueryRowContext(ctx, `SELECT COALESCE(SUM(sev<>'Low'),0), COALESCE(SUM(sev='High'),0) FROM alerts WHERE ts>=?`+a.mutedSQL(), since).Scan(&threats, &high)
	fmt.Fprintf(&b, "Internet: %s down, %s up\n", fmtBytes(wanIn), fmtBytes(wanOut))
	fmt.Fprintf(&b, "Firewall: %d blocked, %d allowed (logged rules)\n", blocks, passes)
	fmt.Fprintf(&b, "Threats: %d medium/high (%d high)\n", threats, high)

	names := a.displayNames()
	a.mu.RLock()
	cs := a.crowdsec
	a.mu.RUnlock()
	if rows, err := db.QueryContext(ctx, `SELECT ip, SUM(down+up) n FROM clients WHERE ts>=? GROUP BY ip ORDER BY n DESC LIMIT 5`, since); err == nil {
		var parts []string
		for rows.Next() {
			var ip string
			var n int64
			rows.Scan(&ip, &n)
			nm := names[ip]
			if nm == "" {
				nm = ip
			}
			parts = append(parts, nm+" "+fmtBytes(n))
		}
		rows.Close()
		if len(parts) > 0 {
			b.WriteString("Top devices: " + strings.Join(parts, ", ") + "\n")
		}
	}
	if rows, err := db.QueryContext(ctx, `SELECT cc, COUNT(*) n FROM fw WHERE ts>=? AND action='block' AND cc<>'' AND cc<>'LAN' GROUP BY cc ORDER BY n DESC LIMIT 5`, since); err == nil {
		var parts []string
		for rows.Next() {
			var cc string
			var n int64
			rows.Scan(&cc, &n)
			parts = append(parts, fmt.Sprintf("%s %d", cc, n))
		}
		rows.Close()
		if len(parts) > 0 {
			b.WriteString("Most blocked countries: " + strings.Join(parts, ", ") + "\n")
		}
	}
	var newDev int64
	db.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices WHERE first_seen>=?`, since).Scan(&newDev)
	fmt.Fprintf(&b, "New devices: %d\n", newDev)
	if cs.Updated > 0 {
		fmt.Fprintf(&b, "CrowdSec: %d active local bans, community blocklist %d IPs\n", len(cs.Bans), cs.Community+cs.Community6)
	}
	title := "fwdash weekly summary"
	if d < 7*24*time.Hour {
		title = "fwdash summary"
	}
	return title, strings.TrimSpace(b.String())
}

func fmtBytes(n int64) string {
	f := float64(n)
	for _, u := range []string{"B", "KB", "MB", "GB", "TB"} {
		if f < 1000 || u == "TB" {
			if u == "B" {
				return fmt.Sprintf("%.0f %s", f, u)
			}
			return fmt.Sprintf("%.1f %s", f, u)
		}
		f /= 1000
	}
	return ""
}

// prettyChange turns "/api/firewall/filter/add_rule/<uuid>" into "firewall filter: add rule".
func prettyChange(d string) string {
	if !strings.HasPrefix(d, "/api/") {
		return d
	}
	parts := strings.Split(strings.Trim(d[5:], "/"), "/")
	if len(parts) < 3 {
		return d
	}
	return parts[0] + " " + parts[1] + ": " + strings.ReplaceAll(parts[2], "_", " ")
}

// displayNames: custom/DHCP/rDNS names plus device-list hostnames.
func (a *App) displayNames() map[string]string {
	a.mu.RLock()
	names := a.allNames()
	a.mu.RUnlock()
	for _, d := range a.deviceList() {
		if names[d.IP] == "" && d.Name != "" {
			names[d.IP] = d.Name
		}
	}
	return names
}
