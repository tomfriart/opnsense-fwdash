package main

// Panel builders, part 1: the registry, shared query helpers, and the
// overview, map, firewall log, top blocked, traffic and threats panels.

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

func init() {
	panelOrder = []panelDef{
		{"overview", "Overview", true, buildOverview},
		{"map", "Traffic by country", true, buildMap},
		{"fwlog", "Firewall log", true, buildFwLog},
		{"tops", "Most blocked", true, buildTops},
		{"traffic", "Traffic per device", true, buildTraffic},
		{"threats", "Threats", true, buildThreats},
		{"rules", "Rule usage", true, buildRules},
		{"crowdsec", "CrowdSec", false, buildCrowdSec},
		{"zenarmor", "Zenarmor", false, buildZenarmor},
		{"devices", "Devices", true, buildDevices},
		{"wireguard", "WireGuard", false, buildWireGuard},
		{"exposure", "Open to the internet", false, buildExposure},
		{"security", "Logins and certificates", false, buildSecurity},
		{"datause", "Data used", true, buildDataUse},
		{"services", "Services", false, buildServices},
		{"quality", "Connection quality", true, buildQuality},
		{"opnsense", "OPNsense status", false, buildOPNsense},
		{"flows", "Who talks to whom", true, buildFlows},
	}
}

// ---------- shared helpers ----------

// live is the "Live" range: charts use the samples in memory, like the dashboard.
func (q *Query) live() bool { return q.Range == "15m" }

// liveWAN is the WAN speed from the 2-second samples of the last 15 minutes.
func (a *App) liveWAN() *Chart {
	a.mu.RLock()
	w := append([]TrafficSample(nil), a.traffic["WAN"]...)
	a.mu.RUnlock()
	if len(w) < 2 {
		return nil
	}
	c := &Chart{ID: "internet", Kind: "area", Unit: "bps", Zoom: true, Step: max(1, (w[len(w)-1].TS-w[0].TS)/int64(len(w)-1))}
	in, out := make([]float64, len(w)), make([]float64, len(w))
	for i, s := range w {
		c.T = append(c.T, s.TS)
		in[i], out[i] = float64(s.In), float64(s.Out)
	}
	c.Series = []Series{{Name: "Download", Color: "#38bdf8", V: in}, {Name: "Upload", Color: "#fb923c", V: out, Line: true}}
	return c
}

// liveClients is download and upload per device from the top-talker samples
// (about every 6 seconds), with the WAN total as a line.
func (a *App) liveClients(label func(string) string) (down, up *Chart) {
	a.mu.RLock()
	cs := append([]ClientSample(nil), a.clientSer...)
	w := append([]TrafficSample(nil), a.traffic["WAN"]...)
	a.mu.RUnlock()
	if len(cs) < 2 {
		return nil, nil
	}
	n := len(cs)
	t := make([]int64, n)
	dm, um := map[string][]float64{}, map[string][]float64{}
	tot := map[string]float64{}
	for i, s := range cs {
		t[i] = s.TS
		for ip, v := range s.Down {
			if dm[ip] == nil {
				dm[ip] = make([]float64, n)
			}
			dm[ip][i] = float64(v)
			tot[ip] += float64(v)
		}
		for ip, v := range s.Up {
			if um[ip] == nil {
				um[ip] = make([]float64, n)
			}
			um[ip][i] = float64(v)
			tot[ip] += float64(v)
		}
	}
	top := topKeys(tot, 8, "other")
	// the WAN sample nearest each client sample
	wIn, wOut := make([]float64, n), make([]float64, n)
	j := 0
	for i, ts := range t {
		for j+1 < len(w) && abs64(w[j+1].TS-ts) <= abs64(w[j].TS-ts) {
			j++
		}
		if j < len(w) {
			wIn[i], wOut[i] = float64(w[j].In), float64(w[j].Out)
		}
	}
	build := func(id string, m map[string][]float64, wan []float64) *Chart {
		c := &Chart{ID: id, Kind: "area", Unit: "bps", T: t, Step: max(1, (t[n-1]-t[0])/int64(n-1)), Zoom: true}
		other := make([]float64, n)
		has := false
		for _, ip := range top {
			v := m[ip]
			if v == nil {
				v = make([]float64, n)
			}
			c.Series = append(c.Series, Series{Name: label(ip), V: v, IP: ip})
		}
		for ip, v := range m {
			if contains(top, ip) {
				continue
			}
			for i := range v {
				other[i] += v[i]
				has = has || v[i] > 0
			}
		}
		if has {
			c.Series = append(c.Series, Series{Name: "Other", V: other})
		}
		c.Series = append(c.Series, Series{Name: "WAN total", Color: "#94a3b8", V: wan, Line: true})
		return c
	}
	return build("download", dm, wIn), build("upload", um, wOut)
}

func (a *App) bucketsFor(q *Query, long bool) bucketer {
	b := newBucketer(q.From, q.To, pickBucket(q.To.Sub(q.From), long))
	b.end = a.measuredUntil(q)
	return b
}

// bucketSQL is the SQL for a row's point number; the numbers are ours, not
// the user's, so they can go in the text.
func bucketSQL(b bucketer) string { return fmt.Sprintf("((ts+%d)/%d)", b.off, b.step) }

func (b bucketer) idxK(k int64) int { return b.idx(k*b.step - b.off) }

// seriesQuery runs a query returning (point, key, value...) and sums the
// values per key into points. %[1]s in the query is the point expression.
func (a *App) seriesQuery(ctx context.Context, b bucketer, query string, nv int, args ...any) (map[string][][]float64, error) {
	rows, err := a.st.db.QueryContext(ctx, fmt.Sprintf(query, bucketSQL(b)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][][]float64{}
	for rows.Next() {
		var k int64
		var key sql.NullString
		vals := make([]sql.NullFloat64, nv)
		dst := []any{&k, &key}
		for i := range vals {
			dst = append(dst, &vals[i])
		}
		if rows.Scan(dst...) != nil {
			continue
		}
		i := b.idxK(k)
		if i < 0 {
			continue
		}
		s := out[key.String]
		if s == nil {
			s = make([][]float64, nv)
			for j := range s {
				s[j] = make([]float64, b.n)
			}
			out[key.String] = s
		}
		for j, v := range vals {
			s[j][i] += v.Float64
		}
	}
	return out, rows.Err()
}

func sum(v []float64) float64 {
	t := 0.0
	for _, x := range v {
		t += x
	}
	return t
}

func peak(v []float64) float64 {
	m := 0.0
	for _, x := range v {
		m = max(m, x)
	}
	return m
}

// toBps turns bytes per point into bits per second. A point that is still
// running counts the time measured so far.
func toBps(v []float64, b bucketer) []float64 {
	out := make([]float64, len(v))
	for i, x := range v {
		out[i] = x * 8 / b.seconds(i)
	}
	return out
}

func (b bucketer) seconds(i int) float64 {
	return float64(min(b.step, max(60000, b.end-b.start-int64(i)*b.step))) / 1000
}

// topKeys gives the n keys with the largest totals.
func topKeys(tot map[string]float64, n int, skip ...string) []string {
	var keys []string
	for k := range tot {
		if k == "" || contains(skip, k) {
			continue
		}
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if tot[keys[i]] != tot[keys[j]] {
			return tot[keys[i]] > tot[keys[j]]
		}
		return keys[i] < keys[j]
	})
	if len(keys) > n {
		keys = keys[:n]
	}
	return keys
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// stackTop makes one series per top key plus "Other" for the rest.
func stackTop(data map[string][]float64, n int, label func(string) string, b bucketer) []Series {
	tot := map[string]float64{}
	for k, v := range data {
		tot[k] = sum(v)
	}
	top := topKeys(tot, n)
	other := make([]float64, b.n)
	hasOther := false
	for k, v := range data {
		if contains(top, k) {
			continue
		}
		for i := range v {
			other[i] += v[i]
			hasOther = hasOther || v[i] != 0
		}
	}
	var out []Series
	for _, k := range top {
		out = append(out, Series{Name: label(k), V: data[k], IP: k})
	}
	if hasOther {
		out = append(out, Series{Name: "Other", V: other})
	}
	return out
}

func (a *App) namesSnapshot() map[string]string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.allNames()
}

func (q *Query) span() (int64, int64) { return q.From.UnixMilli(), q.To.UnixMilli() }

func agoText(ms int64, now time.Time) string {
	if ms <= 0 {
		return "never"
	}
	d := now.Sub(time.UnixMilli(ms))
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d s ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	}
	return fmt.Sprintf("%d days ago", int(d.Hours()/24))
}

// pagedRows runs a table query with COUNT, ORDER BY a whitelisted column and
// one page; for exports it streams every row instead.
type pagedSpec struct {
	from    string   // FROM ... WHERE ... (no ORDER BY)
	args    []any    // for from
	cols    []string // SELECT expressions
	sortBy  []string // per table column: the SQL to sort by ("" = no sort)
	defSort string   // ORDER BY when the user did not pick one
	total   *int64   // the row count when already known (counting can take long)
	scan    func(rows *sql.Rows) ([]Cell, error)
}

func (a *App) pagedTable(ctx context.Context, q *Query, t *Table, p pagedSpec) error {
	t.paged = true
	t.Sort = -1
	order := p.defSort
	if q.Table == t.ID && q.Sort >= 0 && q.Sort < len(p.sortBy) && p.sortBy[q.Sort] != "" {
		dir := " ASC"
		if q.Desc {
			dir = " DESC"
		}
		order = p.sortBy[q.Sort] + dir + ", ts DESC"
		t.Sort, t.Desc = q.Sort, q.Desc
	}
	for i := range t.Cols {
		if i >= len(p.sortBy) || p.sortBy[i] == "" {
			t.Cols[i].NoSort = true
		}
	}
	db := a.st.db
	if p.total != nil {
		t.Total = int(*p.total)
	} else if err := db.QueryRowContext(ctx, `SELECT COUNT(*) `+p.from, p.args...).Scan(&t.Total); err != nil {
		return err
	}
	base := `SELECT ` + strings.Join(p.cols, ", ") + ` ` + p.from + ` ORDER BY ` + order
	if q.Export {
		t.stream = func(ctx context.Context, emit func([]Cell) error) error {
			rows, err := db.QueryContext(ctx, base, p.args...)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				c, err := p.scan(rows)
				if err != nil {
					return err
				}
				if err := emit(c); err != nil {
					return err
				}
			}
			return rows.Err()
		}
		return nil
	}
	off, lim := q.pageOf(t.ID)
	t.Offset = off
	if t.Total == 0 {
		return nil // nothing matches: no need to read it all once more
	}
	rows, err := db.QueryContext(ctx, base+` LIMIT ? OFFSET ?`, append(append([]any{}, p.args...), lim, off)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		c, err := p.scan(rows)
		if err != nil {
			return err
		}
		t.Rows = append(t.Rows, c)
	}
	return rows.Err()
}

func (a *App) rawGone(q *Query, r *Report) {
	if a.rawOld(q) {
		r.Notes = append(r.Notes, fmt.Sprintf("Single events are kept for %d days. Charts and totals for older times come from hourly totals; lists only show the last %d days.", int(a.st.retention.Hours()/24), int(a.st.retention.Hours()/24)))
	}
}

var wanName = regexp.MustCompile(`(?i)wan`)

// ---------- overview ----------

func buildOverview(ctx context.Context, a *App, q *Query, r *Report) error {
	long := a.useRollups(q)
	r.Long = long
	from, to := q.span()
	a.mu.RLock()
	h, bl := a.health, a.blocked
	gws := append([]Gateway(nil), a.health.Gateways...)
	a.mu.RUnlock()
	var wan *Gateway
	for i := range gws {
		if wanName.MatchString(gws[i].Name) && gws[i].Delay >= 0 {
			wan = &gws[i]
			break
		}
	}
	b := a.bucketsFor(q, long)
	fwT, cnt := "fw", "COUNT(*)"
	alT, acnt := "alerts", "COUNT(*)"
	trT := "traffic"
	if long {
		fwT, cnt, alT, acnt, trT = "fw_h", "SUM(n)", "alerts_h", "SUM(n)", "traffic_h"
	}
	ev, err := a.seriesQuery(ctx, b, `SELECT %[1]s k, action, `+cnt+` FROM `+fwT+` WHERE ts>=? AND ts<? GROUP BY k, action`, 1, from, to)
	if err != nil {
		return err
	}
	al, err := a.seriesQuery(ctx, b, `SELECT %[1]s k, sev, `+acnt+` FROM `+alT+` WHERE ts>=? AND ts<?`+a.mutedSQL()+` GROUP BY k, sev`, 1, from, to)
	if err != nil {
		return err
	}
	tr, err := a.seriesQuery(ctx, b, `SELECT %[1]s k, iface, SUM(bin), SUM(bout) FROM `+trT+` WHERE ts>=? AND ts<? GROUP BY k, iface`, 2, from, to)
	if err != nil {
		return err
	}
	get := func(m map[string][][]float64, k string, j int) []float64 {
		if v := m[k]; v != nil {
			return v[j]
		}
		return make([]float64, b.n)
	}
	blocks, passes := sum(get(ev, "block", 0)), sum(get(ev, "pass", 0))
	high, med := sum(get(al, "High", 0)), sum(get(al, "Med", 0))
	wIn, wOut := get(tr, "WAN", 0), get(tr, "WAN", 1)
	status := "—"
	if wan != nil {
		status = wan.Status
		if status == "" {
			status = map[bool]string{true: "Online", false: "Down"}[wan.Online]
		}
	}
	r.Stats = []Stat{
		{Label: "WAN", Value: status},
	}
	if wan != nil {
		r.Stats = append(r.Stats, Stat{Label: "Delay", Value: fmt.Sprintf("%.1f ms", wan.Delay), Sub: fmt.Sprintf("%.1f%% loss · %s", wan.Loss, wan.Name)})
	}
	r.Stats = append(r.Stats,
		Stat{Label: "CPU", Value: fmt.Sprintf("%d%%", h.CPU), Sub: "now"},
		Stat{Label: "Memory", Value: fmt.Sprintf("%.0f%%", h.MemPct), Sub: "now"},
		Stat{Label: "States", Value: fmtNum(h.States), Sub: "connections tracked now"},
		Stat{Label: "Firewall uptime", Value: orDash(h.Uptime)},
		Stat{Label: "OPNsense", Value: orDash(strings.TrimPrefix(h.Version, "OPNsense "))},
		Stat{Label: "Blocked", Value: fmtNum(int64(blocks)), Sub: r.RangeText, Color: "#e11d48"},
		Stat{Label: "Allowed", Value: fmtNum(int64(passes)), Sub: "of rules that log"},
		Stat{Label: "Threats", Value: fmtNum(int64(high + med)), Sub: fmtNum(int64(high)) + " high severity", Color: "#d97706"},
		Stat{Label: "Internet download", Value: fmtBytes(int64(sum(wIn))), Sub: "peak " + fmtBps(int64(peak(toBps(wIn, b))))},
		Stat{Label: "Internet upload", Value: fmtBytes(int64(sum(wOut))), Sub: "peak " + fmtBps(int64(peak(toBps(wOut, b))))},
		Stat{Label: "Blocked countries", Value: blockedCountText(bl), Sub: blockedModeText(bl)},
	)
	t := b.times()
	speed := &Chart{ID: "internet", Kind: "area", Unit: "bps", T: t, Step: b.step, Zoom: true,
		Series: []Series{{Name: "Download", Color: "#38bdf8", V: toBps(wIn, b)}, {Name: "Upload", Color: "#fb923c", V: toBps(wOut, b), Line: true}}}
	if q.live() {
		if c := a.liveWAN(); c != nil {
			speed = c
		}
		a.mu.RLock()
		k := a.kpi()
		a.mu.RUnlock()
		r.Stats = append(r.Stats, Stat{Label: "Internet now", Value: "↓ " + fmtBps(k.WanIn), Sub: "↑ " + fmtBps(k.WanOut) + " · last 6 s"})
	}
	r.add(&Section{Title: "Internet speed", Chart: speed})
	r.add(&Section{Title: "Firewall events", Half: true, Chart: &Chart{ID: "events", Kind: "bar", Unit: "n", T: t, Step: b.step, Zoom: true,
		Series: []Series{{Name: "Blocked", Color: "#f43f5e", V: get(ev, "block", 0)}, {Name: "Allowed", Color: "#2dd4bf", V: get(ev, "pass", 0)}}}})
	r.add(&Section{Title: "Threats", Note: "High and medium severity.", Half: true, Chart: &Chart{ID: "threats", Kind: "bar", Unit: "n", T: t, Step: b.step, Zoom: true,
		Series: []Series{{Name: "High", Color: "#f43f5e", V: get(al, "High", 0)}, {Name: "Medium", Color: "#fbbf24", V: get(al, "Med", 0)}}}})
	gt := &Table{ID: "gateways", Cols: []Col{{Name: "Gateway"}, {Name: "Status"}, {Name: "Delay", Num: true}, {Name: "Loss", Num: true}}, Empty: "OPNsense reports no gateways."}
	for _, g := range gws {
		st := tagC(orDash(g.Status), map[bool]string{true: "grn", false: "red"}[g.Online])
		d, l := Cell{V: g.Delay, T: "—"}, Cell{V: g.Loss, T: "—"}
		if g.Delay >= 0 && g.Online { // down: its 0 ms is no measurement
			d = floatC(g.Delay, " ms")
		}
		if g.Loss >= 0 {
			l = pctC(g.Loss)
		}
		gt.Rows = append(gt.Rows, []Cell{txtC(g.Name), st, d, l})
	}
	r.add(&Section{Title: "Gateways now", Half: true, Table: gt})
	it := &Table{ID: "interfaces", Cols: []Col{{Name: "Interface"}, {Name: "In", Num: true}, {Name: "Out", Num: true}, {Name: "Peak in", Num: true}, {Name: "Peak out", Num: true}}, Empty: "No traffic recorded."}
	for name, v := range tr {
		it.Rows = append(it.Rows, []Cell{txtC(name), bytesC(int64(sum(v[0]))), bytesC(int64(sum(v[1]))), bpsC(int64(peak(toBps(v[0], b)))), bpsC(int64(peak(toBps(v[1], b))))})
	}
	sort.Slice(it.Rows, func(i, j int) bool { return it.Rows[i][1].V.(int64) > it.Rows[j][1].V.(int64) })
	r.add(&Section{Title: "Interfaces", Note: "As seen by the firewall: on WAN, in is download.", Half: true, Table: it})
	if long {
		r.Notes = append(r.Notes, "This range uses hourly totals.")
	}
	return nil
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return s
}

func blockedCountText(b Blocked) string {
	if b.Mode == "allow" {
		return "All except " + fmt.Sprint(len(b.Countries))
	}
	return fmt.Sprint(len(b.Countries))
}

func blockedModeText(b Blocked) string {
	switch b.Mode {
	case "allow":
		return "allowed: " + strings.Join(b.Countries, ", ")
	case "deny":
		return fmtNum(b.Hits) + " packets blocked"
	}
	return "no GeoIP rule blocks countries"
}

// blockedCodes lists the countries a GeoIP rule blocks.
func blockedCodes(b Blocked) []string {
	if b.Mode == "deny" {
		return b.Countries
	}
	if b.Mode != "allow" {
		return nil
	}
	shapesOnce.Do(loadShapes)
	var out []string
	for _, s := range shapes {
		if !contains(b.Countries, s.cc) {
			out = append(out, s.cc)
		}
	}
	return out
}

// ---------- map ----------

func buildMap(ctx context.Context, a *App, q *Query, r *Report) error {
	long := a.useRollups(q)
	r.Long = long
	from, to := q.span()
	metric := q.f("metric")
	if metric != "blocks" {
		metric = "bytes"
	}
	show := map[string]bool{"b": q.f("dots") != "0", "t": q.f("threats") != "0"}
	tsev := q.f("tsev")
	if tsev != "med" && tsev != "high" {
		tsev = "all"
	}
	levels := map[string][]string{"all": {"Low", "Med", "High"}, "med": {"Med", "High"}, "high": {"High"}}[tsev]
	r.Filters = []Filter{{Key: "metric", Label: "Colour by", Type: "select", Value: metric, Options: [][2]string{{"bytes", "Data"}, {"blocks", "Blocked"}}},
		{Key: "dots", Label: "Blocked (red dots)", Type: "check", Value: onOff(show["b"])},
		{Key: "threats", Label: "Threats", Type: "check", Value: onOff(show["t"])},
		{Key: "tsev", Label: "Threat level", Type: "select", Value: tsev, Options: [][2]string{{"all", "All"}, {"med", "Medium and high"}, {"high", "High only"}}}}
	cT, fT, cnt := "countries", "fw", "COUNT(*)"
	if long {
		cT, fT, cnt = "countries_h", "fw_h", "SUM(n)"
	}
	bytes := map[string]float64{}
	blocks := map[string]float64{}
	if err := a.scanKV(ctx, bytes, `SELECT cc, SUM(bytes) FROM `+cT+` WHERE ts>=? AND ts<? AND cc<>'' GROUP BY cc`, from, to); err != nil {
		return err
	}
	if err := a.scanKV(ctx, blocks, `SELECT cc, `+cnt+` FROM `+fT+` WHERE ts>=? AND ts<? AND action='block' AND cc<>'' AND cc<>'LAN' GROUP BY cc`, from, to); err != nil {
		return err
	}
	if q.live() {
		bytes, blocks = map[string]float64{}, map[string]float64{}
		for _, c := range a.geoSnapshot() {
			bytes[c.CC] += float64(c.Bytes)
			if c.CC != "LAN" {
				blocks[c.CC] += float64(c.Blocks)
			}
		}
	}
	delete(bytes, "LAN")
	delete(bytes, "")
	a.mu.RLock()
	bl := a.blocked
	a.mu.RUnlock()
	blockedList := blockedCodes(bl)
	isBlocked := map[string]bool{}
	for _, cc := range blockedList {
		isBlocked[cc] = true
	}
	var totB, totN float64
	for _, v := range bytes {
		totB += v
	}
	for _, v := range blocks {
		totN += v
	}
	reached := 0
	for _, v := range bytes {
		if v > 0 {
			reached++
		}
	}
	r.Stats = []Stat{
		{Label: "Countries with traffic", Value: fmtNum(int64(reached))},
		{Label: "Data", Value: fmtBytes(int64(totB)), Sub: "to and from known countries"},
		{Label: "Blocked", Value: fmtNum(int64(totN)), Sub: "from other countries", Color: "#e11d48"},
		{Label: "Blocked countries", Value: blockedCountText(bl), Sub: blockedModeText(bl)},
	}
	vals, label := bytes, "data"
	if metric == "blocks" {
		vals, label = blocks, "blocks"
	}
	_ = label
	// threats per country, of the levels picked; single alerts are kept RETENTION_DAYS
	threats, bySev, worst, totSev, err := a.threatsByCountry(ctx, from, to, levels)
	if err != nil {
		return err
	}
	var totT int64
	sub := []string{}
	for _, l := range []string{"High", "Med", "Low"} {
		totT += totSev[l]
		if totSev[l] > 0 {
			sub = append(sub, fmtNum(totSev[l])+" "+sevWord[l])
		}
	}
	if len(sub) == 0 {
		sub = append(sub, map[string]string{"all": "none", "med": "no medium or high", "high": "no high"}[tsev])
	}
	r.Stats = append(r.Stats, Stat{Label: "Threats", Value: fmtNum(totT), Sub: strings.Join(sub, " · ") + ", from other countries", Color: "#d97706"})
	gm := &GeoMap{Metric: metric, Label: map[string]string{"bytes": "Data volume", "blocks": "blocks"}[metric], Values: vals, Blocked: blockedList, Show: show, Dots: []MapDot{}}
	for k, per := range map[string]map[string]float64{"b": blocks, "t": threats} {
		if q.Export && !show[k] {
			continue
		}
		for cc, n := range per {
			if x, y, ok := shapeCenter(cc); ok && n > 0 {
				d := MapDot{K: k, CC: cc, N: int64(n), X: x, Y: y}
				if k == "t" {
					d.Sev, d.By = worst[cc], bySev[cc]
				}
				gm.Dots = append(gm.Dots, d)
			}
		}
	}
	// zoomed in, the full view shows where the addresses are (city level)
	if !q.Export && a.geo.HasCity() {
		bp, err := a.blockPointsBetween(ctx, from, to, long)
		if err != nil {
			return err
		}
		gm.Dots = append(gm.Dots, placePoints("b", bp, 1500)...)
		for _, l := range levels {
			tp, err := a.threatPointsBetween(ctx, from, to, l)
			if err != nil {
				return err
			}
			for _, d := range placePoints("t", tp, 1500) {
				d.Sev = l
				gm.Dots = append(gm.Dots, d)
			}
		}
	}
	sort.SliceStable(gm.Dots, func(i, j int) bool { return gm.Dots[i].N < gm.Dots[j].N }) // the biggest on top
	r.add(&Section{Map: gm})
	// data per country over time
	b := a.bucketsFor(q, long)
	ser, err := a.seriesQuery(ctx, b, `SELECT %[1]s k, cc, SUM(bytes) FROM `+cT+` WHERE ts>=? AND ts<? AND cc<>'' AND cc<>'LAN' GROUP BY k, cc`, 1, from, to)
	if err != nil {
		return err
	}
	flat := map[string][]float64{}
	for k, v := range ser {
		flat[k] = toBps(v[0], b)
	}
	r.add(&Section{Title: "Speed by country", Chart: &Chart{ID: "bycountry", Kind: "area", Unit: "bps", T: b.times(), Step: b.step, Zoom: true,
		Series: stackTop(flat, 7, countryName, b)}})
	t := &Table{ID: "countries", Cols: []Col{{Name: "Country", Sub: "Code"}, {Name: "Data", Num: true}, {Name: "Share", Num: true}, {Name: "Blocked", Num: true}, {Name: "GeoIP rule"}}, Empty: "No traffic to other countries in this range."}
	seen := map[string]bool{}
	for cc := range bytes {
		seen[cc] = true
	}
	for cc := range blocks {
		seen[cc] = true
	}
	for cc := range seen {
		share := 0.0
		if totB > 0 {
			share = bytes[cc] / totB * 100
		}
		g := txtC("")
		if isBlocked[cc] {
			g = tagC("blocked", "red")
		}
		t.Rows = append(t.Rows, []Cell{{V: ccTitle(cc), N: cc}, bytesC(int64(bytes[cc])), pctC(share), numC(int64(blocks[cc])), g})
	}
	sort.Slice(t.Rows, func(i, j int) bool {
		bi, bj := t.Rows[i][1].V.(int64), t.Rows[j][1].V.(int64)
		if bi != bj {
			return bi > bj
		}
		return t.Rows[i][3].V.(int64) > t.Rows[j][3].V.(int64)
	})
	r.add(&Section{Title: "Countries", Table: t})
	if long {
		r.Notes = append(r.Notes, "This range uses hourly totals.")
	}
	return nil
}

var sevRank = map[string]int{"High": 3, "Med": 2, "Low": 1}

// threatsByCountry counts the alerts of the given levels per country (not
// muted, not local): in all, per level, the worst level, and per level overall.
func (a *App) threatsByCountry(ctx context.Context, from, to int64, levels []string) (map[string]float64, map[string]map[string]int64, map[string]string, map[string]int64, error) {
	all, by, worst, tot := map[string]float64{}, map[string]map[string]int64{}, map[string]string{}, map[string]int64{}
	rows, err := a.st.db.QueryContext(ctx, `SELECT cc, sev, COUNT(*) FROM alerts WHERE ts>=? AND ts<? AND cc<>'' AND cc<>'LAN' AND sev IN ('`+strings.Join(levels, "','")+`')`+a.mutedSQL()+` GROUP BY cc, sev`, from, to)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var cc, sev string
		var n int64
		if rows.Scan(&cc, &sev, &n) != nil || sevRank[sev] == 0 {
			continue
		}
		all[cc] += float64(n)
		if by[cc] == nil {
			by[cc] = map[string]int64{}
		}
		by[cc][sev] += n
		tot[sev] += n
		if sevRank[sev] > sevRank[worst[cc]] {
			worst[cc] = sev
		}
	}
	return all, by, worst, tot, rows.Err()
}

func (a *App) scanKV(ctx context.Context, into map[string]float64, query string, args ...any) error {
	rows, err := a.st.db.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var k sql.NullString
		var v sql.NullFloat64
		if rows.Scan(&k, &v) == nil {
			into[k.String] += v.Float64
		}
	}
	return rows.Err()
}

// ---------- firewall log ----------

func portName(p int64) string {
	if n := portNames[int(p)]; n != "" {
		return n
	}
	return ""
}

// searchSQL is the condition for a text typed in a list's search field: part of
// one of the words, the whole of one of the numbers, or a device name or a
// service as the page shows them. The column names are ours, the text goes in
// as a value.
func (a *App) searchSQL(text string, words, numbers []string) (string, []any) {
	var or []string
	var args []any
	// only where the text can be: a word is never part of an address or a port
	address := strings.Trim(text, "0123456789abcdefABCDEF.:%_") == ""
	for _, c := range words {
		if address || c != "src" && c != "dst" && c != "real_src" {
			or, args = append(or, c+` LIKE ?`), append(args, "%"+text+"%")
		}
	}
	if n, err := strconv.ParseUint(text, 10, 32); err == nil {
		for _, c := range numbers {
			or, args = append(or, c+`=?`), append(args, int64(n))
		}
	}
	low := strings.ToLower(text)
	var ips []any
	a.mu.RLock()
	for ip, n := range a.allNames() {
		if len(ips) < 1000 && strings.Contains(strings.ToLower(n), low) {
			ips = append(ips, ip)
		}
	}
	a.mu.RUnlock()
	if len(ips) > 0 {
		in := ` IN (?` + strings.Repeat(",?", len(ips)-1) + `)`
		or, args = append(or, `src`+in, `dst`+in), append(append(args, ips...), ips...)
	}
	for p, n := range portNames {
		if strings.Contains(strings.ToLower(n), low) {
			or, args = append(or, `dport=?`), append(args, p)
		}
	}
	return ` AND (` + strings.Join(or, ` OR `) + `)`, args
}

func buildFwLog(ctx context.Context, a *App, q *Query, r *Report) error {
	long := a.useRollups(q)
	r.Long = long
	from, to := q.span()
	act, ifc, text, cc := q.f("action"), q.f("iface"), q.f("q"), strings.ToUpper(q.f("cc"))
	if act != "block" && act != "pass" {
		act = ""
	}
	own := q.f("own")   // "show": also the passes to and from OPNsense itself
	hide := q.f("hide") // a rule whose entries are left out
	where := ` FROM fw WHERE ts>=? AND ts<?`
	args := []any{from, to}
	if hide != "" {
		where += ` AND rule<>?`
		args = append(args, hide)
	}
	ownLeft := false // the list leaves entries out that the hourly totals hold
	if own != "show" {
		own = ""
		a.mu.RLock()
		var ips []string
		for ip := range a.fwIPs {
			ips = append(ips, ip)
		}
		a.mu.RUnlock()
		if len(ips) > 0 && act != "block" {
			ownLeft = true
			ph := strings.TrimSuffix(strings.Repeat("?,", len(ips)), ",")
			where += ` AND NOT (action='pass' AND (src IN (` + ph + `) OR dst IN (` + ph + `)))`
			for range 2 {
				for _, ip := range ips {
					args = append(args, ip)
				}
			}
		}
	}
	if act != "" {
		where += ` AND action=?`
		args = append(args, act)
	}
	if ifc != "" {
		where += ` AND iface=?`
		args = append(args, ifc)
	}
	if cc != "" {
		where += ` AND cc=?`
		args = append(args, cc)
	}
	if text != "" {
		w, wa := a.searchSQL(text, []string{"src", "dst", "rule", "proto", "iface"}, []string{"dport", "sport"})
		where, args = where+w, append(args, wa...)
	}
	ruleOpts := [][2]string{{"", "None"}}
	// the rules of the range, most used first; long ranges read the hourly totals
	ruleQ := `SELECT rule, COUNT(*) c FROM fw WHERE ts>=? AND ts<? AND rule<>'' GROUP BY rule ORDER BY c DESC LIMIT 100`
	if long {
		ruleQ = `SELECT rule, SUM(n) c FROM fw_h WHERE ts>=? AND ts<? AND rule<>'' GROUP BY rule ORDER BY c DESC LIMIT 100`
	}
	if rows, err := a.st.db.QueryContext(ctx, ruleQ, from, to); err == nil {
		for rows.Next() {
			var rl string
			var c int64
			if rows.Scan(&rl, &c) == nil {
				ruleOpts = append(ruleOpts, [2]string{rl, rl + " (" + fmtNum(c) + ")"})
			}
		}
		rows.Close()
	}
	if hide != "" && len(ruleOpts) == 1 {
		ruleOpts = append(ruleOpts, [2]string{hide, hide})
	}
	ifOpts := [][2]string{{"", "All"}}
	// the interfaces of the last hour of the range: reading a whole day of entries for them takes long
	if rows, err := a.st.db.QueryContext(ctx, `SELECT DISTINCT iface FROM fw WHERE ts>=? AND ts<? ORDER BY iface LIMIT 64`, max(from, to-hourMS), to); err == nil {
		for rows.Next() {
			var s string
			if rows.Scan(&s) == nil && s != "" {
				ifOpts = append(ifOpts, [2]string{s, s})
			}
		}
		rows.Close()
	}
	r.Filters = []Filter{
		{Key: "action", Label: "Action", Type: "select", Value: act, Options: [][2]string{{"", "All"}, {"block", "Blocked"}, {"pass", "Allowed"}}},
		{Key: "iface", Label: "Interface", Type: "select", Value: ifc, Options: ifOpts},
		{Key: "cc", Label: "Country", Type: "text", Value: cc},
		{Key: "q", Label: "Search", Type: "text", Value: text},
		{Key: "own", Label: "OPNsense's own passes", Type: "select", Value: own, Options: [][2]string{{"", "Hidden"}, {"show", "Shown"}}},
		{Key: "hide", Label: "Hide rule", Type: "select", Value: hide, Options: ruleOpts},
	}
	var n, nb, np, nsrc, nport int64
	var total *int64
	srcV, portV := "", ""
	// the hourly totals, which know the action, the rule and the country
	hourly := func() {
		w, la := ` FROM fw_h WHERE ts>=? AND ts<?`, []any{from, to}
		if hide != "" {
			w += ` AND rule<>?`
			la = append(la, hide)
		}
		if act != "" {
			w += ` AND action=?`
			la = append(la, act)
		}
		if cc != "" {
			w += ` AND cc=?`
			la = append(la, cc)
		}
		a.st.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(n),0), COALESCE(SUM(CASE WHEN action='block' THEN n END),0), COALESCE(SUM(CASE WHEN action='pass' THEN n END),0)`+w, la...).Scan(&n, &nb, &np)
		if !a.rawOld(q) {
			total = &n // the list holds the same entries
		}
	}
	switch {
	case !long:
		a.st.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(action='block'),0), COALESCE(SUM(action='pass'),0), COUNT(DISTINCT src), COUNT(DISTINCT dport)`+where, args...).Scan(&n, &nb, &np, &nsrc, &nport)
		srcV, portV = fmtNum(nsrc), fmtNum(nport)
		total = &n
	case ifc == "" && text == "" && !ownLeft:
		hourly()
	default:
		// a long range with an interface, a text or OPNsense's own passes left out: counted
		// from the entries, if that is quick enough
		cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		err := a.st.db.QueryRowContext(cctx, `SELECT COUNT(*), COALESCE(SUM(action='block'),0), COALESCE(SUM(action='pass'),0)`+where, args...).Scan(&n, &nb, &np)
		cancel()
		switch {
		case err == nil && !a.rawOld(q):
			total = &n
		case err == nil:
			hourly() // part of the entries is gone
			total = nil
		case ctx.Err() != nil:
			return ctx.Err()
		case ifc == "" && text == "":
			hourly()
			r.Notes = append(r.Notes, "The totals of this range also count what OPNsense itself sent and received.")
		default:
			return fmt.Errorf("too many entries to search %s with these filters: pick a shorter range (6 hours or less is quick)", strings.ToLower(r.RangeText))
		}
	}
	if long {
		srcV, portV = "—", "—"
		r.Notes = append(r.Notes, fmt.Sprintf("Over %d hours, totals and the chart come from the hourly totals (updated every 10 minutes), and the list is sorted by time only. Different sources and ports are counted for %d hours or less.", int(rawSpan.Hours()), int(rawSpan.Hours())))
	}
	r.Stats = []Stat{
		{Label: "Entries", Value: fmtNum(n), Sub: "matching the filters"},
		{Label: "Blocked", Value: fmtNum(nb), Color: "#e11d48"},
		{Label: "Allowed", Value: fmtNum(np)},
		{Label: "Sources", Value: srcV, Sub: "different addresses"},
		{Label: "Ports", Value: portV, Sub: "different destination ports"},
	}
	b := a.bucketsFor(q, long)
	var ser map[string][][]float64
	var err error
	if long {
		w := ` FROM fw_h WHERE ts>=? AND ts<?`
		la := []any{from, to}
		if hide != "" {
			w += ` AND rule<>?`
			la = append(la, hide)
		}
		if act != "" {
			w += ` AND action=?`
			la = append(la, act)
		}
		if cc != "" {
			w += ` AND cc=?`
			la = append(la, cc)
		}
		ser, err = a.seriesQuery(ctx, b, `SELECT %[1]s k, action, SUM(n)`+w+` GROUP BY k, action`, 1, la...)
		if ifc != "" || text != "" {
			r.Notes = append(r.Notes, "The hourly totals have no interface or text: the chart ignores those filters.")
		}
		if ownLeft {
			r.Notes = append(r.Notes, "The chart also counts what OPNsense itself sent and received.")
		}
	} else {
		ser, err = a.seriesQuery(ctx, b, `SELECT %[1]s k, action, COUNT(*)`+where+` GROUP BY k, action`, 1, args...)
	}
	if err != nil {
		return err
	}
	pick := func(k string) []float64 {
		if v := ser[k]; v != nil {
			return v[0]
		}
		return make([]float64, b.n)
	}
	r.add(&Section{Title: "Entries over time", Note: "Click a bar or drag across the chart to zoom in.", Chart: &Chart{ID: "events", Kind: "bar", Unit: "n", T: b.times(), Step: b.step, Zoom: true,
		Series: []Series{{Name: "Blocked", Color: "#f43f5e", V: pick("block")}, {Name: "Allowed", Color: "#2dd4bf", V: pick("pass")}}}})
	a.rawGone(q, r)
	names := a.namesSnapshot()
	sortBy := []string{"ts", "action", "iface", "dir", "proto", "src", "sport", "cc", "dst", "dport", "rule"}
	if long {
		sortBy = []string{"ts"} // sorting millions of entries by another column takes minutes
	}
	t := &Table{ID: "log", Empty: "No entry matches. Only rules with logging on appear here.", Cols: []Col{
		{Name: "Time"}, {Name: "Action"}, {Name: "Interface"}, {Name: "Dir"}, {Name: "Proto"},
		{Name: "Source", Sub: "Source name"}, {Name: "Src port", Num: true}, {Name: "Country"},
		{Name: "Destination", Sub: "Destination name"}, {Name: "Dst port", Num: true, Sub: "Service"}, {Name: "Rule"},
	}}
	err = a.pagedTable(ctx, q, t, pagedSpec{
		from: where, args: args, total: total,
		cols:    []string{"ts", "action", "iface", "dir", "proto", "src", "sport", "cc", "dst", "dport", "rule"},
		sortBy:  sortBy,
		defSort: "ts DESC",
		scan: func(rows *sql.Rows) ([]Cell, error) {
			var ts, sport, dport int64
			var action, iface, dir, proto, src, dst, rule, cc sql.NullString
			if err := rows.Scan(&ts, &action, &iface, &dir, &proto, &src, &sport, &cc, &dst, &dport, &rule); err != nil {
				return nil, err
			}
			ctry := txtC("")
			if cc.String != "" && cc.String != "LAN" {
				ctry = Cell{V: cc.String, N: ccTitle(cc.String)}
			}
			return []Cell{timeC(ts), {V: action.String, K: "act"}, txtC(iface.String), txtC(dir.String), txtC(proto.String),
				ipC(src.String, names[src.String]), portC(sport), ctry,
				ipC(dst.String, names[dst.String]), {V: dport, T: portText(dport), N: portName(dport)}, txtC(rule.String)}, nil
		},
	})
	r.add(&Section{Title: "Entries", Table: t})
	return err
}

func onOff(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func portC(p int64) Cell { return Cell{V: p, T: portText(p)} }
func portText(p int64) string {
	if p <= 0 {
		return "—"
	}
	return fmt.Sprint(p)
}

// ---------- top blocked ----------

func buildTops(ctx context.Context, a *App, q *Query, r *Report) error {
	long := a.useRollups(q)
	r.Long = long
	from, to := q.span()
	b := a.bucketsFor(q, long)
	cnt, fT := "COUNT(*)", "fw"
	if long {
		cnt, fT = "SUM(n)", "fw_h"
	}
	ev, err := a.seriesQuery(ctx, b, `SELECT %[1]s k, '', `+cnt+` FROM `+fT+` WHERE ts>=? AND ts<? AND action='block' GROUP BY k`, 1, from, to)
	if err != nil {
		return err
	}
	bl := make([]float64, b.n)
	if v := ev[""]; v != nil {
		bl = v[0]
	}
	r.Stats = []Stat{{Label: "Blocked", Value: fmtNum(int64(sum(bl))), Sub: r.RangeText, Color: "#e11d48"}}
	r.add(&Section{Title: "Blocked over time", Chart: &Chart{ID: "blocks", Kind: "bar", Unit: "n", T: b.times(), Step: b.step, Zoom: true, Series: []Series{{Name: "Blocked", Color: "#f43f5e", V: bl}}}})
	// trend lines: about 30 points over the range
	sb := newBucketer(q.From, q.To, max(q.To.Sub(q.From).Milliseconds()/30, 60000))
	if long {
		sb = newBucketer(q.From, q.To, max(q.To.Sub(q.From).Milliseconds()/30, hourMS))
	}
	addrs, dports, day0 := a.st.lists(from, "src")
	perDay := long && !strings.Contains(addrs, "fw_src_h")
	if perDay {
		sb = newBucketer(q.From, q.To, 24*hourMS)
	}
	trend := func(query string, keys []string, args ...any) map[string][]float64 {
		out := map[string][]float64{}
		if len(keys) == 0 {
			return out
		}
		ph := strings.TrimSuffix(strings.Repeat("?,", len(keys)), ",")
		all := append([]any{}, args...)
		for _, k := range keys {
			all = append(all, k)
		}
		res, err := a.seriesQuery(ctx, sb, strings.Replace(query, "IN ()", "IN ("+ph+")", 1), 1, all...)
		if err != nil {
			return out
		}
		for k, v := range res {
			out[k] = v[0]
		}
		return out
	}
	names := a.namesSnapshot()
	// sources
	st := &Table{ID: "sources", Cols: []Col{{Name: "Source", Sub: "Name"}, {Name: "Country (remote side)", Sub: "Country name"}, {Name: "Blocked", Num: true}, {Name: "Trend", NoSort: true}, {Name: "First", Num: false}, {Name: "Last"}}, Empty: "Nothing blocked in this period."}
	var keys []string
	var rows *sql.Rows
	if long {
		rows, err = a.st.db.QueryContext(ctx, `SELECT ip, MAX(cc), SUM(n) t, MIN(ts), MAX(ts) FROM `+addrs+` WHERE ts>=? AND ts<? GROUP BY ip ORDER BY t DESC LIMIT 500`, day0, to)
	} else {
		rows, err = a.st.db.QueryContext(ctx, `SELECT src, MAX(cc), COUNT(*) t, MIN(ts), MAX(ts) FROM fw WHERE ts>=? AND ts<? AND action='block' GROUP BY +src ORDER BY t DESC LIMIT 500`, from, to)
	}
	if err != nil {
		return err
	}
	for rows.Next() {
		var ip, cc sql.NullString
		var n, f, l int64
		rows.Scan(&ip, &cc, &n, &f, &l)
		keys = append(keys, ip.String)
		ctry := txtC("")
		if cc.String != "" && cc.String != "LAN" {
			ctry = Cell{V: cc.String, N: ccTitle(cc.String)}
		}
		st.Rows = append(st.Rows, []Cell{ipC(ip.String, names[ip.String]), ctry, numC(n), {V: "", K: "spark"}, timeC(f), timeC(l)})
	}
	rows.Close()
	var tr map[string][]float64
	if long {
		tr = trendDaily(ctx, a, `SELECT ts, ip, SUM(n) FROM `+addrs+` WHERE ts>=? AND ts<? AND ip IN () GROUP BY ts, ip`, keys, sb, day0, to)
	} else {
		tr = trend(`SELECT %[1]s k, src, COUNT(*) FROM fw WHERE ts>=? AND ts<? AND action='block' AND src IN () GROUP BY k, src`, keys, from, to)
	}
	for i, k := range keys {
		st.Rows[i][3].S = tr[k]
	}
	r.add(&Section{Title: "Top blocked sources", Table: st})
	// ports
	pt := &Table{ID: "ports", Cols: []Col{{Name: "Port", Num: true}, {Name: "Proto"}, {Name: "Service"}, {Name: "Blocked", Num: true}, {Name: "Sources", Num: true}, {Name: "Trend", NoSort: true}}, Empty: "Nothing blocked in this period."}
	keys = nil
	if long {
		rows, err = a.st.db.QueryContext(ctx, `SELECT dport, MAX(proto), SUM(n) t, 0 FROM `+dports+` WHERE ts>=? AND ts<? GROUP BY dport ORDER BY t DESC LIMIT 500`, day0, to)
	} else {
		rows, err = a.st.db.QueryContext(ctx, `SELECT dport, MAX(proto), COUNT(*) t, COUNT(DISTINCT src) FROM fw WHERE ts>=? AND ts<? AND action='block' AND dport>0 GROUP BY dport ORDER BY t DESC LIMIT 500`, from, to)
	}
	if err != nil {
		return err
	}
	for rows.Next() {
		var p, n, s int64
		var proto sql.NullString
		rows.Scan(&p, &proto, &n, &s)
		keys = append(keys, fmt.Sprint(p))
		src := numC(s)
		if long {
			src = Cell{V: int64(0), T: "—"}
		}
		pt.Rows = append(pt.Rows, []Cell{portC(p), txtC(proto.String), txtC(portName(p)), numC(n), src, {V: "", K: "spark"}})
	}
	rows.Close()
	if long {
		tr = trendDaily(ctx, a, `SELECT ts, CAST(dport AS TEXT), SUM(n) FROM `+dports+` WHERE ts>=? AND ts<? AND CAST(dport AS TEXT) IN () GROUP BY ts, dport`, keys, sb, day0, to)
	} else {
		tr = trend(`SELECT %[1]s k, CAST(dport AS TEXT), COUNT(*) FROM fw WHERE ts>=? AND ts<? AND action='block' AND CAST(dport AS TEXT) IN () GROUP BY k, dport`, keys, from, to)
	}
	for i, k := range keys {
		pt.Rows[i][5].S = tr[k]
	}
	r.add(&Section{Title: "Top targeted ports", Half: true, Table: pt})
	// rules
	rt := &Table{ID: "rules", Cols: []Col{{Name: "Rule"}, {Name: "Interface"}, {Name: "Blocked", Num: true}, {Name: "Trend", NoSort: true}}, Empty: "Nothing blocked in this period."}
	keys = nil
	if long {
		rows, err = a.st.db.QueryContext(ctx, `SELECT rule, '', SUM(n) t FROM fw_h WHERE ts>=? AND ts<? AND action='block' GROUP BY rule ORDER BY t DESC LIMIT 500`, from, to)
	} else {
		rows, err = a.st.db.QueryContext(ctx, `SELECT rule, MAX(iface), COUNT(*) t FROM fw WHERE ts>=? AND ts<? AND action='block' GROUP BY rule ORDER BY t DESC LIMIT 500`, from, to)
	}
	if err != nil {
		return err
	}
	for rows.Next() {
		var rule, ifc sql.NullString
		var n int64
		rows.Scan(&rule, &ifc, &n)
		keys = append(keys, rule.String)
		label := rule.String
		if label == "" {
			label = "(no label)"
		}
		rt.Rows = append(rt.Rows, []Cell{txtC(label), txtC(ifc.String), numC(n), {V: "", K: "spark"}})
	}
	rows.Close()
	tb := fT
	tr = trend(`SELECT %[1]s k, rule, `+cnt+` FROM `+tb+` WHERE ts>=? AND ts<? AND action='block' AND rule IN () GROUP BY k, rule`, keys, from, to)
	for i, k := range keys {
		rt.Rows[i][3].S = tr[k]
	}
	r.add(&Section{Title: "Rules that blocked most", Half: true, Table: rt})
	if long {
		note := fmt.Sprintf("Counted per hour: the %d busiest senders and %d busiest ports of every hour are kept.", topSrcHour, topPortsHour)
		if perDay {
			note = "Counted per day: the 1,000 busiest senders and 300 busiest ports of every day are kept."
		}
		r.Notes = append(r.Notes, note)
	}
	return nil
}

// trendDaily reads per-day rows (day, key, n) into sparkline points.
func trendDaily(ctx context.Context, a *App, query string, keys []string, b bucketer, args ...any) map[string][]float64 {
	out := map[string][]float64{}
	if len(keys) == 0 {
		return out
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(keys)), ",")
	all := append([]any{}, args...)
	for _, k := range keys {
		all = append(all, k)
	}
	rows, err := a.st.db.QueryContext(ctx, strings.Replace(query, "IN ()", "IN ("+ph+")", 1), all...)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var day int64
		var k sql.NullString
		var n float64
		if rows.Scan(&day, &k, &n) != nil {
			continue
		}
		i := b.idx(day)
		if i < 0 {
			continue
		}
		if out[k.String] == nil {
			out[k.String] = make([]float64, b.n)
		}
		out[k.String][i] += n
	}
	return out
}

// ---------- traffic per client ----------

func buildTraffic(ctx context.Context, a *App, q *Query, r *Report) error {
	long := a.useRollups(q)
	r.Long = long
	from, to := q.span()
	b := a.bucketsFor(q, long)
	cT, tT := "clients", "traffic"
	if long {
		cT, tT = "clients_h", "traffic_h"
	}
	cl, err := a.seriesQuery(ctx, b, `SELECT %[1]s k, ip, SUM(down), SUM(up) FROM `+cT+` WHERE ts>=? AND ts<? GROUP BY k, ip`, 2, from, to)
	if err != nil {
		return err
	}
	tr, err := a.seriesQuery(ctx, b, `SELECT %[1]s k, iface, SUM(bin), SUM(bout) FROM `+tT+` WHERE ts>=? AND ts<? GROUP BY k, iface`, 2, from, to)
	if err != nil {
		return err
	}
	names := a.namesSnapshot()
	label := func(ip string) string {
		if n := names[ip]; n != "" {
			return n
		}
		return ip
	}
	down, up := map[string][]float64{}, map[string][]float64{}
	for ip, v := range cl {
		if ip == "other" {
			continue
		}
		down[ip], up[ip] = toBps(v[0], b), toBps(v[1], b)
	}
	// the same devices in both charts: the top by download + upload
	tot := map[string]float64{}
	for ip, v := range cl {
		if ip != "other" {
			tot[ip] = sum(v[0]) + sum(v[1])
		}
	}
	top := topKeys(tot, 8)
	stack := func(data map[string][]float64) []Series {
		other := make([]float64, b.n)
		has := false
		var out []Series
		for _, ip := range top {
			out = append(out, Series{Name: label(ip), V: data[ip], IP: ip})
		}
		for ip, v := range data {
			if contains(top, ip) {
				continue
			}
			for i := range v {
				other[i] += v[i]
				has = has || v[i] > 0
			}
		}
		if has {
			out = append(out, Series{Name: "Other", V: other})
		}
		return out
	}
	wan := tr["WAN"]
	wIn, wOut := make([]float64, b.n), make([]float64, b.n)
	if wan != nil {
		wIn, wOut = wan[0], wan[1]
	}
	ds := append(stack(down), Series{Name: "WAN total", Color: "#94a3b8", V: toBps(wIn, b), Line: true})
	us := append(stack(up), Series{Name: "WAN total", Color: "#94a3b8", V: toBps(wOut, b), Line: true})
	active := 0
	for _, v := range tot {
		if v > 0 {
			active++
		}
	}
	r.Stats = []Stat{
		{Label: "Downloaded", Value: fmtBytes(int64(sum(wIn))), Sub: "over WAN"},
		{Label: "Uploaded", Value: fmtBytes(int64(sum(wOut))), Sub: "over WAN"},
		{Label: "Peak download", Value: fmtBps(int64(peak(toBps(wIn, b)))), Sub: "average per " + stepText(b.step)},
		{Label: "Peak upload", Value: fmtBps(int64(peak(toBps(wOut, b)))), Sub: "average per " + stepText(b.step)},
		{Label: "Active devices", Value: fmtNum(int64(active))},
	}
	dc := &Chart{ID: "download", Kind: "area", Unit: "bps", T: b.times(), Step: b.step, Zoom: true, Series: ds}
	uc := &Chart{ID: "upload", Kind: "area", Unit: "bps", T: b.times(), Step: b.step, Zoom: true, Series: us}
	if q.live() {
		if d, u := a.liveClients(label); d != nil {
			dc, uc = d, u
		}
	}
	r.add(&Section{Title: "Download per device", Chart: dc})
	r.add(&Section{Title: "Upload per device", Chart: uc})
	var all float64
	for _, v := range tot {
		all += v
	}
	ct := &Table{ID: "devices", Cols: []Col{{Name: "Device", Sub: "Name"}, {Name: "Download", Num: true}, {Name: "Upload", Num: true}, {Name: "Total", Num: true}, {Name: "Share", Num: true}, {Name: "Peak down", Num: true}, {Name: "Peak up", Num: true}}, Empty: "No traffic recorded."}
	for ip, v := range cl {
		if ip == "other" {
			continue
		}
		d, u := sum(v[0]), sum(v[1])
		share := 0.0
		if all > 0 {
			share = (d + u) / all * 100
		}
		ct.Rows = append(ct.Rows, []Cell{ipC(ip, names[ip]), bytesC(int64(d)), bytesC(int64(u)), bytesC(int64(d + u)), pctC(share), bpsC(int64(peak(toBps(v[0], b)))), bpsC(int64(peak(toBps(v[1], b))))})
	}
	sort.Slice(ct.Rows, func(i, j int) bool { return ct.Rows[i][3].V.(int64) > ct.Rows[j][3].V.(int64) })
	r.add(&Section{Title: "Devices", Table: ct})
	it := &Table{ID: "interfaces", Cols: []Col{{Name: "Interface"}, {Name: "In", Num: true}, {Name: "Out", Num: true}, {Name: "Peak in", Num: true}, {Name: "Peak out", Num: true}}, Empty: "No traffic recorded."}
	for name, v := range tr {
		it.Rows = append(it.Rows, []Cell{txtC(name), bytesC(int64(sum(v[0]))), bytesC(int64(sum(v[1]))), bpsC(int64(peak(toBps(v[0], b)))), bpsC(int64(peak(toBps(v[1], b))))})
	}
	sort.Slice(it.Rows, func(i, j int) bool { return it.Rows[i][1].V.(int64) > it.Rows[j][1].V.(int64) })
	r.add(&Section{Title: "Interfaces", Note: "As seen by the firewall: on WAN, in is download; on a LAN, in is what its devices send.", Table: it})
	if long {
		r.Notes = append(r.Notes, "This range uses hourly totals.")
	}
	return nil
}

func stepText(step int64) string {
	d := time.Duration(step) * time.Millisecond
	switch {
	case d >= 24*time.Hour:
		return "day"
	case d >= time.Hour:
		if d == time.Hour {
			return "hour"
		}
		return fmt.Sprintf("%d hours", int(d.Hours()))
	}
	if d == time.Minute {
		return "minute"
	}
	return fmt.Sprintf("%d minutes", int(d.Minutes()))
}

// ---------- threats ----------

func buildThreats(ctx context.Context, a *App, q *Query, r *Report) error {
	long := a.useRollups(q)
	r.Long = long
	from, to := q.span()
	sev, text := q.f("sev"), q.f("q")
	if sev != "all" && sev != "high" {
		sev = "med"
	}
	r.Filters = []Filter{
		{Key: "sev", Label: "Severity", Type: "select", Value: sev, Options: [][2]string{{"med", "High and medium"}, {"high", "High only"}, {"all", "All, with low"}}},
		{Key: "q", Label: "Search", Type: "text", Value: text},
	}
	muted := a.mutedSQL()
	sevSQL := map[string]string{"med": " AND sev<>'Low'", "high": " AND sev='High'", "all": ""}[sev]
	where := ` FROM alerts WHERE ts>=? AND ts<?` + muted + sevSQL
	args := []any{from, to}
	if text != "" {
		w, wa := a.searchSQL(text, []string{"sig", "src", "dst", "real_src", "class", "action"}, []string{"sid", "dport"})
		where, args = where+w, append(args, wa...)
	}
	cnt := map[string]int64{}
	{
		q2 := `SELECT sev, COUNT(*) FROM alerts WHERE ts>=? AND ts<?` + muted + ` GROUP BY sev`
		if long {
			q2 = `SELECT sev, SUM(n) FROM alerts_h WHERE ts>=? AND ts<?` + muted + ` GROUP BY sev`
		}
		if rows, err := a.st.db.QueryContext(ctx, q2, from, to); err == nil {
			for rows.Next() {
				var s string
				var n int64
				if rows.Scan(&s, &n) == nil {
					cnt[s] += n
				}
			}
			rows.Close()
		}
	}
	var nsrc, nsig int64
	a.st.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT CASE WHEN real_src<>'' THEN real_src ELSE src END), COUNT(DISTINCT sid)`+where, args...).Scan(&nsrc, &nsig)
	r.Stats = []Stat{
		{Label: "High", Value: fmtNum(cnt["High"]), Color: "#e11d48"},
		{Label: "Medium", Value: fmtNum(cnt["Med"]), Color: "#d97706"},
		{Label: "Low", Value: fmtNum(cnt["Low"])},
		{Label: "Senders", Value: fmtNum(nsrc), Sub: "matching the filters"},
		{Label: "Signatures", Value: fmtNum(nsig), Sub: "matching the filters"},
	}
	a.mu.RLock()
	nm := len(a.muted)
	a.mu.RUnlock()
	if nm > 0 {
		r.Notes = append(r.Notes, fmt.Sprintf("%d muted signatures are left out everywhere.", nm))
	}
	b := a.bucketsFor(q, long)
	var ser map[string][][]float64
	var err error
	if long {
		ser, err = a.seriesQuery(ctx, b, `SELECT %[1]s k, sev, SUM(n) FROM alerts_h WHERE ts>=? AND ts<?`+muted+sevSQL+` GROUP BY k, sev`, 1, from, to)
	} else {
		ser, err = a.seriesQuery(ctx, b, `SELECT %[1]s k, sev, COUNT(*)`+where+` GROUP BY k, sev`, 1, args...)
	}
	if err != nil {
		return err
	}
	pick := func(k string) []float64 {
		if v := ser[k]; v != nil {
			return v[0]
		}
		return make([]float64, b.n)
	}
	chart := &Chart{ID: "alerts", Kind: "bar", Unit: "n", T: b.times(), Step: b.step, Zoom: true,
		Series: []Series{{Name: "High", Color: "#f43f5e", V: pick("High")}, {Name: "Medium", Color: "#fbbf24", V: pick("Med")}}}
	if sev == "all" {
		chart.Series = append(chart.Series, Series{Name: "Low", Color: "#64748b", V: pick("Low")})
	} else if sev == "high" {
		chart.Series = chart.Series[:1]
	}
	r.add(&Section{Title: "Alerts over time", Chart: chart})
	if a.rawOld(q) {
		note := fmt.Sprintf("Low alerts are listed for %d days; older ones only count in the totals and the chart.", a.st.keepDays())
		var gone int64
		for _, g := range a.goneAlerts(ctx, from, to) {
			if sev != "high" || g.Sev == "High" {
				gone += int64(g.N)
			}
		}
		if gone > 0 {
			note += fmt.Sprintf(" %s older high or medium alerts can't be listed either: their details were already deleted.", fmtNum(gone))
		}
		r.Notes = append(r.Notes, note)
	}
	names := a.namesSnapshot()
	senderSQL := `CASE WHEN real_src<>'' THEN real_src ELSE src END`
	// by signature
	st := &Table{ID: "signatures", Cols: []Col{{Name: "Signature"}, {Name: "SID", Num: true}, {Name: "Severity"}, {Name: "Class"}, {Name: "Alerts", Num: true}, {Name: "Senders", Num: true}, {Name: "Last"}}, Empty: "No alerts in this range."}
	rows, err := a.st.db.QueryContext(ctx, `SELECT sid, MAX(sig), MAX(sev), MAX(class), COUNT(*) n, COUNT(DISTINCT `+senderSQL+`), MAX(ts)`+where+` GROUP BY sid ORDER BY n DESC LIMIT 1000`, args...)
	if err != nil {
		return err
	}
	for rows.Next() {
		var sid, n, ns, last int64
		var sig, sv, class sql.NullString
		rows.Scan(&sid, &sig, &sv, &class, &n, &ns, &last)
		st.Rows = append(st.Rows, []Cell{txtC(sig.String), {V: sid, T: fmt.Sprint(sid)}, {V: sv.String, K: "sev"}, txtC(class.String), numC(n), numC(ns), timeC(last)})
	}
	rows.Close()
	r.add(&Section{Title: "By signature", Table: st})
	// by sender
	ss := &Table{ID: "senders", Cols: []Col{{Name: "Sender", Sub: "Name"}, {Name: "Country", Sub: "Country name"}, {Name: "Alerts", Num: true}, {Name: "Signatures", Num: true}, {Name: "Worst"}, {Name: "Last"}}, Empty: "No alerts in this range."}
	rows, err = a.st.db.QueryContext(ctx, `SELECT `+senderSQL+` s, MAX(cc), COUNT(*) n, COUNT(DISTINCT sid), MAX(CASE sev WHEN 'High' THEN 3 WHEN 'Med' THEN 2 ELSE 1 END), MAX(ts)`+where+` GROUP BY s ORDER BY n DESC LIMIT 1000`, args...)
	if err != nil {
		return err
	}
	for rows.Next() {
		var s, cc sql.NullString
		var n, nsg, worst, last int64
		rows.Scan(&s, &cc, &n, &nsg, &worst, &last)
		ctry := txtC("")
		if cc.String != "" && cc.String != "LAN" {
			ctry = Cell{V: cc.String, N: ccTitle(cc.String)}
		}
		ss.Rows = append(ss.Rows, []Cell{ipC(s.String, names[s.String]), ctry, numC(n), numC(nsg), {V: map[int64]string{3: "High", 2: "Med", 1: "Low"}[worst], K: "sev"}, timeC(last)})
	}
	rows.Close()
	r.add(&Section{Title: "By sender", Table: ss})
	// every alert
	t := &Table{ID: "alerts", Empty: "No alerts in this range.", Cols: []Col{{Name: "Time"}, {Name: "Severity"}, {Name: "Signature"}, {Name: "Class"}, {Name: "Proto"},
		{Name: "Source", Sub: "Source name"}, {Name: "Src port", Num: true}, {Name: "Real sender"}, {Name: "Destination", Sub: "Destination name"}, {Name: "Dst port", Num: true}, {Name: "Country"}, {Name: "Action"}, {Name: "Interface"}}}
	err = a.pagedTable(ctx, q, t, pagedSpec{
		from: where, args: args,
		cols:    []string{"ts", "sev", "sig", "class", "proto", "src", "sport", "real_src", "dst", "dport", "cc", "action", "iface"},
		sortBy:  []string{"ts", "CASE sev WHEN 'High' THEN 3 WHEN 'Med' THEN 2 ELSE 1 END", "sig", "class", "proto", "src", "sport", "real_src", "dst", "dport", "cc", "action", "iface"},
		defSort: "ts DESC",
		scan: func(rows *sql.Rows) ([]Cell, error) {
			var ts, sport, dport int64
			var sv, sig, class, proto, src, real, dst, cc, action, iface sql.NullString
			if err := rows.Scan(&ts, &sv, &sig, &class, &proto, &src, &sport, &real, &dst, &dport, &cc, &action, &iface); err != nil {
				return nil, err
			}
			rs := txtC("")
			if real.String != "" {
				rs = ipC(real.String, names[real.String])
			}
			return []Cell{timeC(ts), {V: sv.String, K: "sev"}, txtC(sig.String), txtC(class.String), txtC(proto.String),
				ipC(src.String, names[src.String]), portC(sport), rs, ipC(dst.String, names[dst.String]), portC(dport), txtC(cc.String), txtC(action.String), txtC(iface.String)}, nil
		},
	})
	r.add(&Section{Title: "Every alert", Table: t})
	return err
}
