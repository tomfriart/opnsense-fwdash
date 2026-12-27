package main

// Panel builders, part 2: rules, CrowdSec, Zenarmor, devices, WireGuard,
// exposure, logins and certificates, data use, services, connection quality,
// OPNsense status and flows.

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// ---------- rules ----------

func buildRules(ctx context.Context, a *App, q *Query, r *Report) error {
	long := a.useRollups(q)
	r.Long = long
	from, to := q.span()
	view := q.f("view")
	if view != "unused" && view != "disabled" {
		view = "all"
	}
	r.Filters = []Filter{{Key: "view", Label: "Show", Type: "select", Value: view, Options: [][2]string{{"all", "All rules"}, {"unused", "Never matched"}, {"disabled", "Disabled"}}}}
	a.mu.RLock()
	rules := append([]RuleUse(nil), a.rules...)
	a.mu.RUnlock()
	fT, cnt := "fw", "COUNT(*)"
	if long {
		fT, cnt = "fw_h", "SUM(n)"
	}
	hits := map[string]float64{}
	if err := a.scanKV(ctx, hits, `SELECT rule, `+cnt+` FROM `+fT+` WHERE ts>=? AND ts<? GROUP BY rule`, from, to); err != nil {
		return err
	}
	var active, unused, disabled int
	for _, x := range rules {
		switch {
		case !x.Enabled:
			disabled++
		case x.HasStats:
			active++
			if x.Packets == 0 {
				unused++
			}
		}
	}
	r.Stats = []Stat{
		{Label: "Rules", Value: fmtNum(int64(len(rules)))},
		{Label: "Active", Value: fmtNum(int64(active))},
		{Label: "Never matched", Value: fmtNum(int64(unused)), Sub: "since the counters last reset", Color: "#d97706"},
		{Label: "Disabled", Value: fmtNum(int64(disabled))},
	}
	r.Notes = append(r.Notes, "OPNsense resets the rule counters whenever the rules are reloaded, so “never matched” means something only after a few days. “Logged hits” counts firewall log entries in the range, for rules with logging on.")
	b := a.bucketsFor(q, long)
	ser, err := a.seriesQuery(ctx, b, `SELECT %[1]s k, rule, `+cnt+` FROM `+fT+` WHERE ts>=? AND ts<? GROUP BY k, rule`, 1, from, to)
	if err != nil {
		return err
	}
	flat := map[string][]float64{}
	for k, v := range ser {
		flat[k] = v[0]
	}
	r.add(&Section{Title: "Logged hits per rule", Chart: &Chart{ID: "hits", Kind: "area", Unit: "n", T: b.times(), Step: b.step, Zoom: true,
		Series: stackTop(flat, 7, func(s string) string {
			if s == "" {
				return "(no label)"
			}
			return s
		}, b)}})
	t := &Table{ID: "rules", Cols: []Col{{Name: "Rule"}, {Name: "Interface"}, {Name: "Action"}, {Name: "State"}, {Name: "Packets", Num: true}, {Name: "Data", Num: true}, {Name: "States now", Num: true}, {Name: "Evaluated", Num: true}, {Name: "Logged hits", Num: true}}, Empty: "No rules in this view."}
	for _, x := range rules {
		if view == "unused" && !(x.Enabled && x.HasStats && x.Packets == 0) || view == "disabled" && x.Enabled {
			continue
		}
		desc := x.Desc
		if desc == "" {
			desc = "(no description)"
		}
		name := Cell{V: desc}
		if x.Auto {
			name.N = "automatic"
		}
		state := tagC("active", "grn")
		switch {
		case !x.Enabled:
			state = tagC("disabled", "gry")
		case !x.HasStats:
			state = tagC("not loaded", "yel")
		case x.Packets == 0:
			state = tagC("never matched", "yel")
		}
		act := strings.ToLower(x.Action)
		if act != "pass" {
			act = "block"
		}
		row := []Cell{name, txtC(orDash(x.Iface)), {V: act, T: strings.ToLower(x.Action), K: "act"}, state}
		if x.HasStats {
			row = append(row, numC(x.Packets), bytesC(x.Bytes), numC(x.States), numC(x.Evals))
		} else {
			row = append(row, Cell{V: int64(-1), T: "—"}, Cell{V: int64(-1), T: "—"}, Cell{V: int64(-1), T: "—"}, Cell{V: int64(-1), T: "—"})
		}
		row = append(row, numC(int64(hits[x.Desc])))
		t.Rows = append(t.Rows, row)
	}
	r.add(&Section{Title: "Rules", Table: t})
	return nil
}

// ---------- CrowdSec ----------

var knownScenarios = map[string]string{
	"pf-scan-multi_ports": "Port scan", "http-probing": "Looks for weak pages", "http-crawl-non_statics": "Crawls the website",
	"http-bad-user-agent": "Known attack tool", "http-sensitive-files": "Looks for private files", "http-path-traversal-probing": "Looks for private files",
}

var (
	scenarioBF  = regexp.MustCompile(`^(.+?)(-slow)?-bf(_user-enum)?$`)
	scenarioCVE = regexp.MustCompile(`(?i)cve-(\d{4}-\d+)`)
)

// prettyScenario says in words what a CrowdSec scenario found. The tile on the
// page does the same (plain in panels-security.js).
func prettyScenario(s string) string {
	if i := strings.LastIndexByte(s, '/'); i >= 0 {
		s = s[i+1:]
	}
	if w := knownScenarios[s]; w != "" {
		return w
	}
	words := strings.NewReplacer("-", " ", "_", " ")
	if m := scenarioBF.FindStringSubmatch(s); m != nil {
		return "Guesses passwords, " + strings.ToUpper(words.Replace(m[1]))
	}
	if m := scenarioCVE.FindStringSubmatch(s); m != nil {
		return "Tries CVE-" + m[1]
	}
	if s = words.Replace(s); s == "" {
		return "Unknown"
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func buildCrowdSec(ctx context.Context, a *App, q *Query, r *Report) error {
	a.mu.RLock()
	c := a.crowdsec
	c.Bans = append([]CSBan(nil), c.Bans...)
	c.Alerts = append([]CSAlert(nil), c.Alerts...)
	a.mu.RUnlock()
	if c.Updated == 0 {
		r.Notes = append(r.Notes, "No CrowdSec data: it is not installed on OPNsense, or fwdash could not read it yet.")
		return nil
	}
	run := tagText(c.Running, "running", "not running")
	r.Stats = []Stat{
		{Label: "CrowdSec", Value: run},
		{Label: "Local bans now", Value: fmtNum(int64(len(c.Bans))), Color: "#e11d48"},
		{Label: "Community blocklist", Value: fmtNum(c.Community + c.Community6), Sub: fmtNum(c.Community) + " IPv4 · " + fmtNum(c.Community6) + " IPv6"},
		{Label: "Alerts", Value: fmtNum(int64(len(c.Alerts)))},
	}
	bt := &Table{ID: "bans", Cols: []Col{{Name: "Address"}, {Name: "Country", Sub: "Country name"}, {Name: "Network"}, {Name: "Reason"}, {Name: "Events", Num: true}, {Name: "Action"}, {Name: "Ends in"}}, Empty: "No active local bans."}
	for _, x := range c.Bans {
		bt.Rows = append(bt.Rows, []Cell{ipC(x.IP, ""), ccCell(x.CC), txtC(x.AS), txtC(prettyScenario(x.Reason)), numC(int64(x.Events)), txtC(x.Action), txtC(x.Expires)})
	}
	r.add(&Section{Title: "Active bans", Table: bt})
	at := &Table{ID: "alerts", Cols: []Col{{Name: "Time"}, {Name: "Address"}, {Name: "Country", Sub: "Country name"}, {Name: "Network"}, {Name: "Scenario"}, {Name: "Decisions"}}, Empty: "No alerts."}
	for _, x := range c.Alerts {
		at.Rows = append(at.Rows, []Cell{timeC(x.Created), ipC(x.IP, ""), ccCell(x.CC), txtC(x.AS), txtC(prettyScenario(x.Reason)), txtC(x.Decisions)})
	}
	r.add(&Section{Title: "Recent alerts", Table: at})
	r.Notes = append(r.Notes, "The community blocklist is shared by all CrowdSec users; your firewall drops these addresses before any other rule.")
	return nil
}

func tagText(ok bool, yes, no string) string {
	if ok {
		return yes
	}
	return no
}

func ccCell(cc string) Cell {
	if cc == "" || cc == "LAN" {
		return txtC("")
	}
	return Cell{V: cc, N: ccTitle(cc)}
}

// ---------- Zenarmor ----------

func buildZenarmor(ctx context.Context, a *App, q *Query, r *Report) error {
	a.mu.RLock()
	z := a.zen
	a.mu.RUnlock()
	if z.Updated == 0 {
		r.Notes = append(r.Notes, "Waiting for Zenarmor data.")
		return nil
	}
	if !z.Installed {
		r.Notes = append(r.Notes, "Zenarmor is not installed on this firewall.")
		return nil
	}
	state := "filtering"
	if z.Bypass {
		state = "bypass"
	} else if !z.Engine {
		state = "engine stopped"
	}
	cti := "offline"
	if z.CTI {
		cti = fmt.Sprintf("online · %d ms", z.CTIms)
	}
	r.Stats = []Stat{
		{Label: "State", Value: state, Sub: strings.TrimSpace(z.Mode + " mode · v" + z.Version)},
		{Label: "Threats detected", Value: fmtNum(z.Threats), Color: "#d97706"},
		{Label: "Threats blocked", Value: fmtNum(z.Blocked), Color: "#e11d48"},
		{Label: "Active devices", Value: fmtNum(z.Devices)},
		{Label: "Threat intel", Value: cti},
		{Label: "Reporting database", Value: tagText(z.Database, orDash(z.DBName), "not running")},
	}
	r.Notes = append(r.Notes, "Counts cover the period of the Zenarmor dashboard. Interfaces: "+orDash(strings.Join(z.Ifaces, ", "))+".")
	list := func(id, title, valName string, items []ZenItem, bytes bool, ips bool) {
		t := &Table{ID: id, Cols: []Col{{Name: title}, {Name: valName, Num: true}}, Empty: "Nothing."}
		for _, i := range items {
			v := numC(i.N)
			if bytes {
				v = bytesC(i.N)
			}
			c := txtC(i.Label)
			if ips {
				c = ipC(i.Label, a.nameFor(i.Label))
			}
			t.Rows = append(t.Rows, []Cell{c, v})
		}
		r.add(&Section{Title: title, Half: true, Table: t})
	}
	list("categories", "Threat categories", "Count", z.ThreatCats, false, false)
	list("apps", "Top applications", "Data", z.Apps, true, false)
	list("hosts", "Top local hosts", "Data", z.Hosts, true, true)
	return nil
}

// ---------- devices ----------

func buildDevices(ctx context.Context, a *App, q *Query, r *Report) error {
	long := a.useRollups(q)
	from, to := q.span()
	devs := a.deviceList()
	bypass := a.dnsBypassList("")
	a.mu.RLock()
	paused := map[string]bool{}
	for ip := range a.more.Paused {
		paused[ip] = true
	}
	sched := map[string]bool{}
	for ip := range a.more.SchedOn {
		sched[ip] = true
	}
	watch := map[string]bool{}
	for m, on := range a.more.Watch {
		watch[m] = on
	}
	a.mu.RUnlock()
	own := map[string]bool{}
	for _, x := range bypass {
		if !x.Redirected {
			own[x.IP] = true
		}
	}
	cT := "clients"
	if long {
		cT = "clients_h"
	}
	use := map[string][2]int64{}
	rows, err := a.st.db.QueryContext(ctx, `SELECT ip, SUM(down), SUM(up) FROM `+cT+` WHERE ts>=? AND ts<? GROUP BY ip`, from, to)
	if err != nil {
		return err
	}
	for rows.Next() {
		var ip string
		var d, u int64
		if rows.Scan(&ip, &d, &u) == nil {
			use[ip] = [2]int64{d, u}
		}
	}
	rows.Close()
	var online, fresh, np, nown int
	t := &Table{ID: "devices", Cols: []Col{{Name: "Device"}, {Name: "IP"}, {Name: "MAC"}, {Name: "Vendor"}, {Name: "Network"}, {Name: "Status"}, {Name: "Now", Num: true},
		{Name: "Download", Num: true}, {Name: "Upload", Num: true}, {Name: "First seen"}, {Name: "Last seen"}, {Name: "Notes"}}, Empty: "No devices yet."}
	for _, d := range devs {
		name := a.nameFor(d.IP)
		if name == "" {
			name = d.Name
		}
		if name == "" {
			name = "unknown"
		}
		var flags []string
		if d.New {
			flags = append(flags, "new")
			fresh++
		}
		if paused[d.IP] {
			flags = append(flags, "paused")
			np++
		} else if sched[d.IP] {
			flags = append(flags, "paused by schedule")
			np++
		}
		if watch[d.MAC] {
			flags = append(flags, "watched")
		}
		if own[d.IP] {
			flags = append(flags, "own DNS")
			nown++
		}
		st := tagC("offline", "gry")
		if d.Online {
			st = tagC("online", "grn")
			online++
		}
		first := timeC(d.FirstSeen)
		if d.FirstSeen <= 1 {
			first = Cell{V: int64(0), T: "before fwdash"}
		}
		u := use[d.IP]
		t.Rows = append(t.Rows, []Cell{txtC(name), ipC(d.IP, ""), txtC(d.MAC), txtC(d.Vendor), txtC(d.Iface), st, bpsC(d.Down + d.Up),
			bytesC(u[0]), bytesC(u[1]), first, timeC(d.LastSeen), txtC(strings.Join(flags, ", "))})
	}
	r.Stats = []Stat{
		{Label: "Devices", Value: fmtNum(int64(len(devs)))},
		{Label: "Online", Value: fmtNum(int64(online))},
		{Label: "New", Value: fmtNum(int64(fresh)), Sub: "first seen recently"},
		{Label: "Paused", Value: fmtNum(int64(np))},
		{Label: "Own DNS", Value: fmtNum(int64(nown)), Sub: "ask an outside DNS server"},
	}
	r.add(&Section{Title: "Devices", Note: "Download and upload are for the chosen range; “Now” is the current speed.", Table: t})
	return nil
}

// ---------- WireGuard ----------

func buildWireGuard(ctx context.Context, a *App, q *Query, r *Report) error {
	a.mu.RLock()
	peers := append([]WGPeer(nil), a.wg...)
	quiet := map[string]bool{}
	for k, v := range a.more.WgQuiet {
		quiet[k] = v
	}
	a.mu.RUnlock()
	on := 0
	t := &Table{ID: "peers", Cols: []Col{{Name: "Peer"}, {Name: "Tunnel"}, {Name: "Endpoint"}, {Name: "Status"}, {Name: "Last handshake"}, {Name: "Received", Num: true}, {Name: "Sent", Num: true}, {Name: "Offline alert"}}, Empty: "No WireGuard peers."}
	for _, p := range peers {
		up := p.HSAge >= 0 && p.HSAge < 180
		if up {
			on++
		}
		hs := Cell{V: p.HSAge, T: "never"}
		if p.HSAge >= 0 {
			hs.T = agoText(time.Now().Add(-time.Duration(p.HSAge)*time.Second).UnixMilli(), time.Now())
		}
		t.Rows = append(t.Rows, []Cell{txtC(p.Name), txtC(p.Tunnel), txtC(orDash(p.Endpoint)), tagC(tagText(up, "online", "offline"), map[bool]string{true: "grn", false: "gry"}[up]), hs,
			bytesC(p.RX), bytesC(p.TX), txtC(tagText(!quiet[p.Tunnel+"/"+p.Name], "on", "off"))})
	}
	r.Stats = []Stat{{Label: "Peers", Value: fmtNum(int64(len(peers)))}, {Label: "Online", Value: fmtNum(int64(on)), Sub: "handshake in the last 3 minutes"}}
	r.add(&Section{Title: "Peers", Table: t})
	return nil
}

// ---------- exposure ----------

func buildExposure(ctx context.Context, a *App, q *Query, r *Report) error {
	a.mu.RLock()
	list := append([]Exposed(nil), a.more.Exposure...)
	a.mu.RUnlock()
	enabled := 0
	t := &Table{ID: "exposed", Cols: []Col{{Name: "Kind"}, {Name: "Description"}, {Name: "Interface"}, {Name: "Port"}, {Name: "Goes to", Sub: "Name"}, {Name: "Target port"},
		{Name: "Allowed from"}, {Name: "GeoIP"}, {Name: "Open now", Num: true}, {Name: "Packets", Num: true}, {Name: "Blocked 24 h", Num: true}, {Name: "Enabled"}}, Empty: "Nothing is exposed."}
	for _, e := range list {
		if e.Enabled {
			enabled++
		}
		kind := tagC("WAN rule", "gry")
		switch {
		case e.Kind == "forward" && e.Via == "tunnel":
			kind = tagC("Tunnel forward", "yel")
		case e.Kind == "forward":
			kind = tagC("Port forward", "yel")
		case strings.HasPrefix(e.Iface, "all interfaces"):
			kind = tagC("Floating rule", "gry")
		}
		target := Cell{V: "", T: "this firewall"}
		if e.Target != "" {
			target = ipC(e.Target, a.nameFor(e.Target))
		}
		t.Rows = append(t.Rows, []Cell{kind, txtC(orDash(e.Desc)), txtC(e.Iface), txtC(orDash(e.Proto) + "/" + orDash(e.Port)), target, txtC(e.TPort),
			txtC(e.Source), txtC(e.Geo), numC(int64(e.States)), numC(e.Packets), numC(e.Blocked), tagC(tagText(e.Enabled, "yes", "no"), map[bool]string{true: "grn", false: "gry"}[e.Enabled])})
	}
	r.Stats = []Stat{{Label: "Enabled", Value: fmtNum(int64(enabled)), Sub: "port forwards and inbound WAN rules"}, {Label: "Disabled", Value: fmtNum(int64(len(list) - enabled))}}
	r.Notes = append(r.Notes, "Forwards on internal networks (LAN, VLANs) are left out: the internet cannot reach them. A tunnel forward is reachable when the far end of the VPN (a VPS, say) forwards to it. Port forwards have no packet counters in pf; “Open now” counts their connections.")
	r.add(&Section{Title: "Port forwards and WAN rules", Table: t})
	return nil
}

// ---------- logins and certificates ----------

func buildSecurity(ctx context.Context, a *App, q *Query, r *Report) error {
	a.mu.RLock()
	logins := append([]Login(nil), a.more.Logins...)
	certs := append([]Cert(nil), a.more.Certs...)
	a.mu.RUnlock()
	fails := 0
	lt := &Table{ID: "logins", Cols: []Col{{Name: "Time"}, {Name: "Result"}, {Name: "User"}, {Name: "Service"}, {Name: "From"}, {Name: "Note"}}, Empty: "No logins in the recent log."}
	for _, l := range logins {
		res := tagC("OK", "grn")
		if !l.OK {
			res = tagC("FAILED", "red")
			if !l.Fallback {
				fails++
			}
		}
		note := ""
		if l.Fallback {
			note = "TOTP check right before the password check: the same attempt"
		}
		lt.Rows = append(lt.Rows, []Cell{timeC(l.TS), res, txtC(l.User), txtC(l.Service), ipC(l.From, ""), txtC(note)})
	}
	now := time.Now()
	soon := 0
	ct := &Table{ID: "certs", Cols: []Col{{Name: "Certificate"}, {Name: "Common name"}, {Name: "Expires"}, {Name: "Days left", Num: true}, {Name: "In use"}, {Name: "Renewal"}, {Name: "Last renewal"}}, Empty: "No certificates."}
	for _, c := range certs {
		days := int64(time.UnixMilli(c.Expires).Sub(now).Hours() / 24)
		color := "grn"
		switch {
		case days < 14:
			color = "red"
		case days < 30:
			color = "yel"
		}
		if c.InUse && days < 30 {
			soon++
		}
		ren := "manual"
		if c.ACME {
			ren = tagText(c.AutoOn, "ACME auto-renew", "ACME, auto-renew off")
		}
		last := txtC("—")
		if c.RenewOK != nil {
			last = tagC(tagText(*c.RenewOK, "OK", "failed"), map[bool]string{true: "grn", false: "red"}[*c.RenewOK])
		}
		ct.Rows = append(ct.Rows, []Cell{txtC(c.Name), txtC(c.CN), {V: c.Expires, T: time.UnixMilli(c.Expires).Format("2 Jan 2006")}, {V: days, T: fmtNum(days), K: "tag-" + color}, txtC(tagText(c.InUse, "yes", "no")), txtC(ren), last})
	}
	r.Stats = []Stat{
		{Label: "Logins in the log", Value: fmtNum(int64(len(logins)))},
		{Label: "Failed", Value: fmtNum(int64(fails)), Color: "#e11d48"},
		{Label: "Certificates", Value: fmtNum(int64(len(certs)))},
		{Label: "Expiring within 30 days", Value: fmtNum(int64(soon)), Sub: "in use"},
	}
	r.add(&Section{Title: "Logins to OPNsense", Table: lt})
	r.add(&Section{Title: "Certificates", Table: ct})
	return nil
}

// ---------- data use per day ----------

func buildDataUse(ctx context.Context, a *App, q *Query, r *Report) error {
	fromDay := q.From.Format("2006-01-02")
	toDay := q.To.Add(-time.Millisecond).Format("2006-01-02")
	rows, err := a.st.db.QueryContext(ctx, `SELECT day, ip, down, up FROM client_daily WHERE day>=? AND day<=?`, fromDay, toDay)
	if err != nil {
		return err
	}
	start := time.Date(q.From.Year(), q.From.Month(), q.From.Day(), 0, 0, 0, 0, time.Local)
	b := newBucketer(start, q.To.Add(-time.Millisecond), 24*hourMS)
	per := map[string][]float64{}
	down, up := map[string]int64{}, map[string]int64{}
	byDay := make([]float64, b.n)
	for rows.Next() {
		var day, ip string
		var d, u int64
		if rows.Scan(&day, &ip, &d, &u) != nil {
			continue
		}
		t, err := time.ParseInLocation("2006-01-02", day, time.Local)
		if err != nil {
			continue
		}
		i := b.idx(t.UnixMilli() + 12*hourMS) // midday: safe across summer time
		if i < 0 {
			continue
		}
		if per[ip] == nil {
			per[ip] = make([]float64, b.n)
		}
		per[ip][i] += float64(d + u)
		byDay[i] += float64(d + u)
		down[ip] += d
		up[ip] += u
	}
	rows.Close()
	names := a.namesSnapshot()
	label := func(ip string) string {
		if n := names[ip]; n != "" {
			return n
		}
		return ip
	}
	var td, tu int64
	for ip := range down {
		td += down[ip]
		tu += up[ip]
	}
	busy, busyV := -1, 0.0
	for i, v := range byDay {
		if v > busyV {
			busy, busyV = i, v
		}
	}
	busyText := "—"
	if busy >= 0 {
		busyText = time.UnixMilli(b.times()[busy]).Format("Mon 2 Jan")
	}
	r.Stats = []Stat{
		{Label: "Total", Value: fmtBytes(td + tu)},
		{Label: "Download", Value: fmtBytes(td)},
		{Label: "Upload", Value: fmtBytes(tu)},
		{Label: "Devices", Value: fmtNum(int64(len(down)))},
		{Label: "Busiest day", Value: busyText, Sub: fmtBytes(int64(busyV))},
	}
	r.add(&Section{Title: "Data per day", Chart: &Chart{ID: "days", Kind: "bar", Unit: "bytes", T: b.times(), Step: b.step, Zoom: true, Series: stackTop(per, 8, label, b)}})
	a.mu.RLock()
	limits := map[string]float64{}
	for k, v := range a.more.Limits {
		limits[k] = v
	}
	a.mu.RUnlock()
	// this month so far, for the limits
	now := q.now
	mStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.Local).Format("2006-01-02")
	month := map[string]float64{}
	a.scanKV(ctx, month, `SELECT ip, SUM(down)+SUM(up) FROM client_daily WHERE day>=? GROUP BY ip`, mStart)
	t := &Table{ID: "devices", Cols: []Col{{Name: "Device", Sub: "Name"}, {Name: "Download", Num: true}, {Name: "Upload", Num: true}, {Name: "Total", Num: true}, {Name: "Share", Num: true}, {Name: "Monthly limit", Num: true}, {Name: "This month", Num: true}}, Empty: "No data use recorded in this range."}
	for ip := range down {
		tot := down[ip] + up[ip]
		share := 0.0
		if td+tu > 0 {
			share = float64(tot) / float64(td+tu) * 100
		}
		lim := Cell{V: 0.0, T: "none"}
		used := Cell{V: month[ip], T: fmtBytes(int64(month[ip]))}
		if l := limits[ip]; l > 0 {
			lim = Cell{V: l, T: fmt.Sprintf("%g GB", l)}
			pct := month[ip] / (l * 1e9) * 100
			color := "blu"
			if pct >= 100 {
				color = "red"
			} else if pct >= 80 {
				color = "yel"
			}
			used = Cell{V: pct, T: fmt.Sprintf("%.0f%% · %s", pct, fmtBytes(int64(month[ip]))), K: "tag-" + color}
		}
		t.Rows = append(t.Rows, []Cell{ipC(ip, names[ip]), bytesC(down[ip]), bytesC(up[ip]), bytesC(tot), pctC(share), lim, used})
	}
	sort.Slice(t.Rows, func(i, j int) bool { return t.Rows[i][3].V.(int64) > t.Rows[j][3].V.(int64) })
	r.add(&Section{Title: "Per device", Table: t})
	r.Notes = append(r.Notes, "Counted per local day, kept for 13 months. Limits apply to download + upload and reset on the 1st.")
	return nil
}

// ---------- services ----------

func buildServices(ctx context.Context, a *App, q *Query, r *Report) error {
	a.mu.RLock()
	sv := append([]Service(nil), a.more.Services...)
	a.mu.RUnlock()
	down := 0
	t := &Table{ID: "services", Cols: []Col{{Name: "Service"}, {Name: "Name"}, {Name: "ID"}, {Name: "State"}, {Name: "Managed by"}}, Empty: "No services reported yet."}
	for _, s := range sv {
		if !s.Running {
			down++
		}
		t.Rows = append(t.Rows, []Cell{txtC(orDash(s.Desc)), txtC(s.Name), txtC(s.ID), tagC(tagText(s.Running, "running", "stopped"), map[bool]string{true: "grn", false: "red"}[s.Running]), txtC(tagText(s.Locked, "OPNsense", "you"))})
	}
	sort.SliceStable(t.Rows, func(i, j int) bool {
		return t.Rows[i][3].V.(string) == "stopped" && t.Rows[j][3].V.(string) != "stopped"
	})
	r.Stats = []Stat{{Label: "Services", Value: fmtNum(int64(len(sv)))}, {Label: "Running", Value: fmtNum(int64(len(sv) - down))}, {Label: "Stopped", Value: fmtNum(int64(down)), Color: "#e11d48"}}
	r.add(&Section{Title: "Services", Table: t})
	return nil
}

// ---------- connection quality ----------

func buildQuality(ctx context.Context, a *App, q *Query, r *Report) error {
	from, to := q.span()
	gwSel := q.f("gw")
	opts := [][2]string{{"", "All gateways"}}
	if rows, err := a.st.db.QueryContext(ctx, `SELECT DISTINCT name FROM gw WHERE ts>=? AND ts<? ORDER BY name`, from, to); err == nil {
		for rows.Next() {
			var n string
			if rows.Scan(&n) == nil {
				opts = append(opts, [2]string{n, n})
			}
		}
		rows.Close()
	}
	r.Filters = []Filter{{Key: "gw", Label: "Gateway", Type: "select", Value: gwSel, Options: opts}}
	where := ` FROM gw WHERE ts>=? AND ts<?`
	args := []any{from, to}
	if gwSel != "" {
		where += ` AND name=?`
		args = append(args, gwSel)
	}
	b := a.bucketsFor(q, false)
	ser, err := a.seriesQuery(ctx, b, `SELECT %[1]s k, name, AVG(CASE WHEN delay>=0 THEN delay END), AVG(CASE WHEN loss>=0 THEN loss END)`+where+` GROUP BY k, name`, 2, args...)
	if err != nil {
		return err
	}
	var names []string
	for n := range ser {
		names = append(names, n)
	}
	sort.Strings(names)
	var ds, ls []Series
	for _, n := range names {
		ds = append(ds, Series{Name: n, V: ser[n][0]})
		ls = append(ls, Series{Name: n, V: ser[n][1]})
	}
	r.add(&Section{Title: "Delay", Chart: &Chart{ID: "delay", Kind: "line", Unit: "ms", T: b.times(), Step: b.step, Zoom: true, Series: ds}})
	r.add(&Section{Title: "Packet loss", Chart: &Chart{ID: "loss", Kind: "line", Unit: "pct", T: b.times(), Step: b.step, Zoom: true, Series: ls}})
	t := &Table{ID: "gateways", Cols: []Col{{Name: "Gateway"}, {Name: "Average delay", Num: true}, {Name: "Worst minute", Num: true}, {Name: "Average loss", Num: true}, {Name: "Worst loss", Num: true}, {Name: "Minutes down", Num: true}, {Name: "Minutes measured", Num: true}}, Empty: "No gateway measurements in this range."}
	rows, err := a.st.db.QueryContext(ctx, `SELECT name, AVG(CASE WHEN delay>=0 THEN delay END), MAX(CASE WHEN delay>=0 THEN delay END), AVG(CASE WHEN loss>=0 THEN loss END), MAX(CASE WHEN loss>=0 THEN loss END), SUM(down>0), SUM(delay>=0 OR loss>=0)`+where+` GROUP BY name ORDER BY name`, args...)
	if err != nil {
		return err
	}
	var worstLoss, worstDelay float64
	var downMin int64
	for rows.Next() {
		var n string
		var ad, md, al, ml sql.NullFloat64
		var dn, cnt int64
		if rows.Scan(&n, &ad, &md, &al, &ml, &dn, &cnt) != nil {
			continue
		}
		worstLoss, worstDelay = max(worstLoss, ml.Float64), max(worstDelay, md.Float64)
		downMin += dn
		ms := func(v sql.NullFloat64) Cell { // not measured: a dash
			if !v.Valid {
				return Cell{V: -1, T: "—"}
			}
			return floatC(v.Float64, " ms")
		}
		pc := func(v sql.NullFloat64) Cell {
			if !v.Valid {
				return Cell{V: -1, T: "—"}
			}
			return pctC(v.Float64)
		}
		t.Rows = append(t.Rows, []Cell{txtC(n), ms(ad), ms(md), pc(al), pc(ml), numC(dn), numC(cnt)})
	}
	rows.Close()
	r.Stats = []Stat{
		{Label: "Gateways", Value: fmtNum(int64(len(t.Rows)))},
		{Label: "Worst delay", Value: fmt.Sprintf("%.0f ms", worstDelay), Sub: "one-minute average"},
		{Label: "Worst loss", Value: fmt.Sprintf("%.1f%%", worstLoss), Sub: "one-minute average"},
		{Label: "Minutes down", Value: fmtNum(downMin), Color: "#e11d48"},
	}
	r.add(&Section{Title: "Per gateway", Table: t})
	if a.useRollups(q) {
		r.Notes = append(r.Notes, fmt.Sprintf("Gateway measurements are kept for %d days.", int(a.st.retention.Hours()/24)))
	}
	return nil
}

// ---------- OPNsense status ----------

// selfStat is the stat for the check of fwdash itself.
func selfStat(s SelfAudit) Stat {
	st := Stat{Label: "fwdash itself", Value: "not checked yet", Sub: "checked at OSV.dev once a day"}
	switch {
	case s.Off:
		st.Value, st.Sub = "not checked", "SELF_VULN_CHECK=false"
	case s.Checked > 0:
		st.Value = fmt.Sprintf("%d known vulnerabilities", len(s.Vulns))
		if len(s.Vulns) == 1 {
			st.Value = "1 known vulnerability"
		}
		if len(s.Vulns) == 0 {
			st.Value = "No known vulnerabilities"
		} else {
			st.Color = "#e11d48"
		}
		st.Sub = "Go " + orDash(s.Go) + " · checked " + agoText(s.Checked, time.Now())
		if s.Err != "" {
			st.Sub += " · the last check failed"
		}
	case s.Err != "":
		st.Sub = "could not check: " + s.Err
	}
	return st
}

func buildOPNsense(ctx context.Context, a *App, q *Query, r *Report) error {
	a.mu.RLock()
	f, au, self := a.firmware, a.audit, a.selfAudit
	f.Packages = append([]FwPkg(nil), f.Packages...)
	au.Vulns = append([]Vuln(nil), au.Vulns...)
	self.Vulns = append([]SelfVuln(nil), self.Vulns...)
	configs := append([]ConfigChange(nil), a.configs...)
	m := a.more
	ifs := append([]IfHealth(nil), m.IfHealth...)
	pools := append([]Pool(nil), m.Pools...)
	temps := append([]Temp(nil), m.Temps...)
	a.mu.RUnlock()
	upd := "Up to date"
	if f.Status == "update" || f.Status == "upgrade" {
		upd = orDash(f.Message)
	}
	auditText, auditSub := "not checked yet", "fwdash runs OPNsense's security audit every 6 hours"
	if au.Checked > 0 {
		auditText = fmt.Sprintf("%d known vulnerabilities", len(au.Vulns))
		if len(au.Vulns) == 0 {
			auditText = "No known vulnerabilities"
		}
		auditSub = "checked " + agoText(au.Checked, time.Now())
	}
	r.Stats = []Stat{
		{Label: "Version", Value: orDash(f.Version)},
		{Label: "Updates", Value: upd, Sub: "last check " + orDash(f.Checked)},
		{Label: "Security", Value: auditText, Sub: auditSub},
		selfStat(self),
	}
	if f.NeedsReboot {
		r.Stats = append(r.Stats, Stat{Label: "Reboot", Value: "needed", Color: "#e11d48"})
	}
	if f.Major != "" {
		r.Stats = append(r.Stats, Stat{Label: "Major upgrade", Value: f.Major + " available"})
	}
	if len(f.Packages) > 0 {
		t := &Table{ID: "packages", Cols: []Col{{Name: "Package"}, {Name: "Change"}, {Name: "From"}, {Name: "To"}}}
		for _, p := range f.Packages {
			t.Rows = append(t.Rows, []Cell{txtC(p.Name), txtC(p.Kind), txtC(p.From), txtC(p.To)})
		}
		r.add(&Section{Title: "Pending update", Table: t})
	}
	if len(au.Vulns) > 0 {
		t := &Table{ID: "vulns", Cols: []Col{{Name: "Package"}, {Name: "Installed"}, {Name: "Advisory"}, {Name: "CVEs"}, {Name: "Fixed by update"}}}
		for _, v := range au.Vulns {
			t.Rows = append(t.Rows, []Cell{txtC(v.Name), txtC(v.Version), txtC(v.Title), txtC(strings.Join(v.CVEs, ", ")), txtC(orDash(v.FixedBy))})
		}
		r.add(&Section{Title: "Known vulnerabilities", Table: t})
	}
	if len(self.Vulns) > 0 {
		t := &Table{ID: "selfvulns", Cols: []Col{{Name: "Package"}, {Name: "Version"}, {Name: "Advisory"}, {Name: "ID"}, {Name: "CVEs"}, {Name: "Fixed in"}}}
		for _, v := range self.Vulns {
			t.Rows = append(t.Rows, []Cell{txtC(selfPkgName(v.Pkg)), txtC(v.Version), txtC(v.Title), txtC(v.ID), txtC(strings.Join(v.CVEs, ", ")), txtC(orDash(v.Fixed))})
		}
		r.add(&Section{Title: "Known vulnerabilities in fwdash itself", Note: "Update fwdash when a newer image is out (docker compose pull).", Table: t})
	}
	ct := &Table{ID: "changes", Cols: []Col{{Name: "Time"}, {Name: "Change"}, {Name: "By"}}, Empty: "No changes recorded."}
	for _, c := range configs {
		ct.Rows = append(ct.Rows, []Cell{timeC(c.TS), txtC(c.Desc), txtC(c.User)})
	}
	r.add(&Section{Title: "Configuration changes", Table: ct})
	it := &Table{ID: "interfaces", Cols: []Col{{Name: "Interface"}, {Name: "Device"}, {Name: "Errors in, last hour", Num: true}, {Name: "Errors out, last hour", Num: true}, {Name: "Drops, last hour", Num: true}, {Name: "Errors in since boot", Num: true}, {Name: "Errors out since boot", Num: true}, {Name: "Drops since boot", Num: true}, {Name: "Collisions", Num: true}}, Empty: "Not read yet."}
	for _, i := range ifs {
		it.Rows = append(it.Rows, []Cell{txtC(i.Name), txtC(i.Device), numC(i.DInErrors), numC(i.DOutErrors), numC(i.DDrops), numC(i.InErrors), numC(i.OutErrors), numC(i.Drops), numC(i.Coll)})
	}
	r.add(&Section{Title: "Interfaces", Table: it})
	pt := &Table{ID: "pools", Cols: []Col{{Name: "DHCP pool"}, {Name: "Range"}, {Name: "Used", Num: true}, {Name: "Size", Num: true}, {Name: "Full", Num: true}}, Empty: "No DHCP pools."}
	for _, p := range pools {
		pct := 0.0
		if p.Size > 0 {
			pct = float64(p.Used) / float64(p.Size) * 100
		}
		pt.Rows = append(pt.Rows, []Cell{txtC(p.Name), txtC(p.Range), numC(int64(p.Used)), numC(int64(p.Size)), pctC(pct)})
	}
	r.add(&Section{Title: "DHCP pools", Half: true, Table: pt})
	tt := &Table{ID: "temps", Cols: []Col{{Name: "Sensor"}, {Name: "Temperature", Num: true}}, Empty: "No temperature sensors."}
	for _, x := range temps {
		tt.Rows = append(tt.Rows, []Cell{txtC(x.Name), floatC(x.C, " °C")})
	}
	r.add(&Section{Title: "Temperature", Half: true, Table: tt})
	return nil
}

// ---------- flows ----------

func buildFlows(ctx context.Context, a *App, q *Query, r *Report) error {
	from, to := q.span()
	client := q.f("client")
	names := a.namesSnapshot()
	opts := [][2]string{{"", "All devices"}}
	if rows, err := a.st.db.QueryContext(ctx, `SELECT client, SUM(bytes) t FROM peers WHERE ts>=? AND ts<? GROUP BY client ORDER BY t DESC LIMIT 200`, from, to); err == nil {
		for rows.Next() {
			var ip string
			var n int64
			if rows.Scan(&ip, &n) == nil {
				l := ip
				if names[ip] != "" {
					l = names[ip] + " · " + ip
				}
				opts = append(opts, [2]string{ip, l})
			}
		}
		rows.Close()
	}
	r.Filters = []Filter{{Key: "client", Label: "Device", Type: "select", Value: client, Options: opts}}
	where := ` FROM peers WHERE ts>=? AND ts<?`
	args := []any{from, to}
	if client != "" {
		where += ` AND client=?`
		args = append(args, client)
	}
	remoteName := func(c, ip string) string {
		if d := a.domains.lookup(c, ip); d != "" {
			return d
		}
		if h := a.hosts.get(ip); h != "" {
			return h
		}
		return a.geo.Lookup(ip).Org
	}
	// right now, from the live top talkers
	if q.Range == "15m" {
		a.mu.RLock()
		talkers := append([]Talker(nil), a.talkers...)
		a.mu.RUnlock()
		nt := &Table{ID: "now", Cols: []Col{{Name: "Device", Sub: "Name"}, {Name: "Remote", Sub: "Remote name"}, {Name: "Country", Sub: "Country name"}, {Name: "Network"}, {Name: "Speed", Num: true}}, Empty: "Nothing is talking right now."}
		for _, t := range talkers {
			if client != "" && t.IP != client {
				continue
			}
			for _, p := range t.Peers {
				n := p.Domain
				if n == "" {
					n = p.Host
				}
				nt.Rows = append(nt.Rows, []Cell{ipC(t.IP, names[t.IP]), ipC(p.Addr, n), ccCell(p.CC), txtC(p.Org), bpsC(p.Bps)})
			}
		}
		sort.Slice(nt.Rows, func(i, j int) bool { return nt.Rows[i][4].V.(int64) > nt.Rows[j][4].V.(int64) })
		r.add(&Section{Title: "Right now", Table: nt})
	}
	var total, pairs, remotes int64
	a.st.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(bytes),0), COUNT(DISTINCT client||'>'||remote), COUNT(DISTINCT remote)`+where, args...).Scan(&total, &pairs, &remotes)
	r.Stats = []Stat{
		{Label: "Data", Value: fmtBytes(total), Sub: "to the busiest destinations"},
		{Label: "Destinations", Value: fmtNum(remotes)},
		{Label: "Device → destination pairs", Value: fmtNum(pairs)},
	}
	pt := &Table{ID: "pairs", Cols: []Col{{Name: "Device", Sub: "Name"}, {Name: "Destination", Sub: "Destination name"}, {Name: "Country", Sub: "Country name"}, {Name: "Data", Num: true}}, Empty: "No flows recorded in this range."}
	rows, err := a.st.db.QueryContext(ctx, `SELECT client, remote, MAX(cc), SUM(bytes) t`+where+` GROUP BY client, remote ORDER BY t DESC LIMIT 2000`, args...)
	if err != nil {
		return err
	}
	for rows.Next() {
		var c, rm, cc string
		var n int64
		if rows.Scan(&c, &rm, &cc, &n) == nil {
			pt.Rows = append(pt.Rows, []Cell{ipC(c, names[c]), ipC(rm, remoteName(c, rm)), ccCell(cc), bytesC(n)})
		}
	}
	rows.Close()
	r.add(&Section{Title: "Device → destination", Table: pt})
	dt := &Table{ID: "destinations", Cols: []Col{{Name: "Destination", Sub: "Name"}, {Name: "Network"}, {Name: "Country", Sub: "Country name"}, {Name: "Data", Num: true}, {Name: "Devices", Num: true}}, Empty: "No flows recorded in this range."}
	rows, err = a.st.db.QueryContext(ctx, `SELECT remote, MAX(cc), SUM(bytes) t, COUNT(DISTINCT client)`+where+` GROUP BY remote ORDER BY t DESC LIMIT 1000`, args...)
	if err != nil {
		return err
	}
	for rows.Next() {
		var rm, cc string
		var n, nc int64
		if rows.Scan(&rm, &cc, &n, &nc) == nil {
			dt.Rows = append(dt.Rows, []Cell{ipC(rm, remoteName(client, rm)), txtC(a.geo.Lookup(rm).Org), ccCell(cc), bytesC(n), numC(nc)})
		}
	}
	rows.Close()
	r.add(&Section{Title: "Destinations", Table: dt})
	r.Notes = append(r.Notes, fmt.Sprintf("fwdash stores the 15 busiest destinations per device per minute, for %d days.", int(a.st.retention.Hours()/24)))
	return nil
}
