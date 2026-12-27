package main

// Panel reports: one description of a panel's data (stats, charts, tables)
// that feeds both the maximized view (as JSON) and the HTML, CSV and TXT
// exports (reportout.go). Each panel has a builder in reportpanels*.go.

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	maxPageRows = 1000                 // rows per page in the big view
	maxSpan     = 400 * 24 * time.Hour // the rollups keep 400 days
)

// Cell is one table value: V is the raw value (string, int64 or float64) for
// sorting and CSV, T the text to show when it differs, K a kind the views
// style (ip, time, act, sev, tag-*), N a second line (a name), S a sparkline.
type Cell struct {
	V any       `json:"v"`
	T string    `json:"t,omitempty"`
	K string    `json:"k,omitempty"`
	N string    `json:"n,omitempty"`
	S []float64 `json:"s,omitempty"`
}

func txtC(s string) Cell { return Cell{V: s} }
func numC(n int64) Cell  { return Cell{V: n, T: fmtNum(n)} }
func bytesC(n int64) Cell {
	return Cell{V: n, T: fmtBytes(n)}
}
func bpsC(n int64) Cell   { return Cell{V: n, T: fmtBps(n)} }
func timeC(ms int64) Cell { return Cell{V: ms, K: "time"} }
func ipC(ip, name string) Cell {
	return Cell{V: ip, K: "ip", N: name}
}
func tagC(text, color string) Cell { return Cell{V: text, K: "tag-" + color} }
func pctC(f float64) Cell          { return Cell{V: f, T: fmt.Sprintf("%.1f%%", f)} }
func floatC(f float64, unit string) Cell {
	return Cell{V: f, T: strconv.FormatFloat(f, 'f', 1, 64) + unit}
}

// Text gives what a person reads in the cell.
func (c Cell) Text() string {
	if c.T != "" {
		return c.T
	}
	if c.K == "time" {
		if ms, ok := c.V.(int64); ok && ms > 0 {
			return time.UnixMilli(ms).Format("2 Jan 15:04:05")
		}
		return ""
	}
	return rawText(c.V)
}

// Raw gives the value for CSV: plain numbers, full local times.
func (c Cell) Raw() string {
	if c.K == "time" {
		if ms, ok := c.V.(int64); ok && ms > 0 {
			return time.UnixMilli(ms).Format("2006-01-02 15:04:05")
		}
		return ""
	}
	if _, ok := c.V.(string); ok && c.T != "" && c.K == "" {
		return c.T
	}
	return rawText(c.V)
}

func rawText(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case int64:
		return strconv.FormatInt(x, 10)
	case int:
		return strconv.Itoa(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		if x {
			return "yes"
		}
		return "no"
	}
	return fmt.Sprint(v)
}

// fmtNum writes 1234567 as 1,234,567.
func fmtNum(n int64) string {
	s := strconv.FormatInt(n, 10)
	neg := strings.HasPrefix(s, "-")
	if neg {
		s = s[1:]
	}
	var b strings.Builder
	for i, r := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(r)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

type Col struct {
	Name   string `json:"name"`
	Num    bool   `json:"num,omitempty"`
	Sub    string `json:"sub,omitempty"` // CSV/TXT: the cell's N goes in its own column with this name
	NoSort bool   `json:"noSort,omitempty"`
}

type Table struct {
	ID     string   `json:"id"`
	Cols   []Col    `json:"cols"`
	Rows   [][]Cell `json:"rows"`
	Total  int      `json:"total"`
	Offset int      `json:"offset"`
	Sort   int      `json:"sort"` // column, -1 = the builder's order
	Desc   bool     `json:"desc"`
	Empty  string   `json:"empty,omitempty"` // text when there are no rows
	// exports of big tables read rows straight from the database
	stream func(ctx context.Context, emit func([]Cell) error) error
	paged  bool // the builder sorted and paged it already (SQL)
}

type Series struct {
	Name  string    `json:"name"`
	Color string    `json:"color,omitempty"`
	V     []float64 `json:"v"`
	Line  bool      `json:"line,omitempty"` // drawn as a dashed line over the stack
	IP    string    `json:"ip,omitempty"`   // opens the device or IP details
}

type Chart struct {
	ID     string   `json:"id"`
	Kind   string   `json:"kind"` // area (stacked), bar (stacked), line
	Unit   string   `json:"unit"` // bps, bytes, n, ms, pct
	T      []int64  `json:"t"`
	Step   int64    `json:"step"` // ms per point
	Series []Series `json:"series"`
	Zoom   bool     `json:"zoom,omitempty"` // a click or drag narrows the time range
	W      int      `json:"-"`              // drawing width (chartWide or chartHalf)
	SVG    string   `json:"svg,omitempty"`
}

// cutAfter drops the last points of a graph from a moment on.
func (c *Chart) cutAfter(end int64) {
	n := len(c.T)
	for n > 1 && c.T[n-1] >= end {
		n--
	}
	c.T = c.T[:n]
	for i := range c.Series {
		if len(c.Series[i].V) > n {
			c.Series[i].V = c.Series[i].V[:n]
		}
	}
}

type Stat struct {
	Label string `json:"label"`
	Value string `json:"value"`
	Sub   string `json:"sub,omitempty"`
	Color string `json:"color,omitempty"`
}

type Section struct {
	Title string  `json:"title,omitempty"`
	Note  string  `json:"note,omitempty"`
	Half  bool    `json:"half,omitempty"` // two of these share a row
	Stats []Stat  `json:"stats,omitempty"`
	Chart *Chart  `json:"chart,omitempty"`
	Table *Table  `json:"table,omitempty"`
	Map   *GeoMap `json:"map,omitempty"`
}

type Filter struct {
	Key     string      `json:"key"`
	Label   string      `json:"label"`
	Type    string      `json:"type"` // select, text
	Options [][2]string `json:"options,omitempty"`
	Value   string      `json:"value"`
}

type Report struct {
	ID        string     `json:"id"`
	Title     string     `json:"title"`
	Range     string     `json:"range"`
	RangeText string     `json:"rangeText"`
	From      int64      `json:"from"`
	To        int64      `json:"to"`
	Ranged    bool       `json:"ranged"` // the time range changes what it shows
	Long      bool       `json:"long"`   // charts come from the hourly totals
	Stats     []Stat     `json:"stats,omitempty"`
	Sections  []*Section `json:"sections"`
	Notes     []string   `json:"notes,omitempty"`
	Filters   []Filter   `json:"filters,omitempty"`
	Made      int64      `json:"made"`
}

func (r *Report) add(s *Section) *Section { r.Sections = append(r.Sections, s); return s }

// Query is what a big view or an export asks for.
type Query struct {
	Range    string
	From, To time.Time
	Limit    int // rows per table; -1 = all (exports)
	Offset   int
	Table    string // the table Sort/Desc/Offset apply to
	Sort     int
	Desc     bool
	F        url.Values
	Export   bool
	now      time.Time
}

func (q *Query) f(k string) string { return strings.TrimSpace(q.F.Get(k)) }

// pageOf gives the offset and limit for one table.
func (q *Query) pageOf(id string) (offset, limit int) {
	if q.Limit < 0 {
		return 0, -1
	}
	if q.Table == id {
		return q.Offset, q.Limit
	}
	return 0, q.Limit
}

var rangePresets = map[string]time.Duration{
	"15m": 15 * time.Minute, "1h": time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour,
	"30d": 30 * 24 * time.Hour, "1y": 365 * 24 * time.Hour,
}

func rangeText(q *Query) string {
	switch q.Range {
	case "15m":
		return "last 15 minutes"
	case "1h":
		return "last hour"
	case "24h":
		return "last 24 hours"
	case "7d":
		return "last 7 days"
	case "30d":
		return "last 30 days"
	case "1y":
		return "last year"
	case "month":
		return q.From.Format("January 2006") + " so far"
	case "lastmonth":
		return q.From.Format("January 2006")
	}
	f, t := q.From, q.To
	if f.Year() == t.Year() && f.YearDay() == t.YearDay() {
		return f.Format("Mon 2 Jan 2006 15:04") + " – " + t.Format("15:04")
	}
	return f.Format("Mon 2 Jan 2006 15:04") + " – " + t.Format("Mon 2 Jan 2006 15:04")
}

func parseQuery(v url.Values, now time.Time) (Query, error) {
	q := Query{F: v, now: now, Limit: 100, Sort: -1, Table: v.Get("table")}
	q.Range = v.Get("range")
	if q.Range == "" {
		q.Range = "15m"
	}
	switch {
	case rangePresets[q.Range] > 0:
		d := rangePresets[q.Range]
		q.To, q.From = now, now.Add(-d)
		// from the start of a step of the graph on, so the first one is whole
		q.From = time.UnixMilli(newBucketer(q.From, q.To, pickBucket(d, d > rawSpan)).start)
	case q.Range == "month":
		q.From, q.To = time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location()), now
	case q.Range == "lastmonth":
		q.To = time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location())
		q.From = q.To.AddDate(0, -1, 0)
	case q.Range == "custom":
		f, err1 := strconv.ParseInt(v.Get("from"), 10, 64)
		t, err2 := strconv.ParseInt(v.Get("to"), 10, 64)
		if err1 != nil || err2 != nil {
			return q, errors.New("from and to must be times in milliseconds")
		}
		q.From, q.To = time.UnixMilli(f), time.UnixMilli(t)
		if q.To.After(now) {
			q.To = now
		}
		if !q.From.Before(q.To) {
			return q, errors.New("the start must be before the end")
		}
		if now.Sub(q.From) > maxSpan {
			return q, errors.New("fwdash keeps history for 400 days")
		}
	default:
		return q, errors.New("unknown range " + strconv.Quote(q.Range))
	}
	if s := v.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 {
			return q, errors.New("limit must be a positive number")
		}
		q.Limit = min(n, maxPageRows)
	}
	if s := v.Get("offset"); s != "" {
		n, _ := strconv.Atoi(s)
		q.Offset = max(0, n)
	}
	if s := v.Get("sort"); s != "" {
		n, err := strconv.Atoi(s)
		if err == nil && n >= 0 {
			q.Sort = n
		}
	}
	q.Desc = v.Get("desc") == "1"
	return q, nil
}

// pickBucket chooses the time step of a chart: about 240 points, on round
// steps; the hourly rollups can't go finer than an hour.
func pickBucket(span time.Duration, long bool) int64 {
	steps := []time.Duration{time.Minute, 2 * time.Minute, 5 * time.Minute, 10 * time.Minute, 15 * time.Minute, 30 * time.Minute,
		time.Hour, 2 * time.Hour, 3 * time.Hour, 6 * time.Hour, 12 * time.Hour, 24 * time.Hour}
	want := span / 240
	for _, s := range steps {
		if s >= want && (!long || s >= time.Hour) {
			return s.Milliseconds()
		}
	}
	return (24 * time.Hour).Milliseconds()
}

// bucketer maps times to chart points; steps of an hour or more line up with
// local hours and days.
type bucketer struct {
	start, step, off int64
	n                int
	end              int64 // the measurements are complete up to here
}

func newBucketer(from, to time.Time, step int64) bucketer {
	_, offS := from.Zone()
	off := int64(offS) * 1000
	if step < hourMS {
		off = 0
	}
	start := (from.UnixMilli()+off)/step*step - off
	n := int((to.UnixMilli()-start)/step) + 1
	if n < 1 {
		n = 1
	}
	return bucketer{start: start, step: step, off: off, n: n, end: to.UnixMilli()}
}

func (b bucketer) times() []int64 {
	out := make([]int64, b.n)
	for i := range out {
		out[i] = b.start + int64(i)*b.step
	}
	return out
}

func (b bucketer) idx(ts int64) int {
	if ts < b.start {
		return -1
	}
	i := int((ts - b.start) / b.step)
	if i >= b.n {
		return -1
	}
	return i
}

// finishTable sorts (when asked for this table) and cuts one page.
func finishTable(t *Table, q *Query) {
	if t.paged {
		return
	}
	t.Sort = -1
	if q.Table == t.ID && q.Sort >= 0 && q.Sort < len(t.Cols) && !t.Cols[q.Sort].NoSort {
		c, desc := q.Sort, q.Desc
		sort.SliceStable(t.Rows, func(i, j int) bool {
			l := less(t.Rows[i][c], t.Rows[j][c])
			if desc {
				return less(t.Rows[j][c], t.Rows[i][c])
			}
			return l
		})
		t.Sort, t.Desc = c, desc
	}
	t.Total = len(t.Rows)
	off, lim := q.pageOf(t.ID)
	if off > len(t.Rows) {
		off = len(t.Rows)
	}
	t.Offset = off
	end := len(t.Rows)
	if lim >= 0 && off+lim < end {
		end = off + lim
	}
	t.Rows = t.Rows[off:end]
}

func less(a, b Cell) bool {
	fa, oka := numOf(a.V)
	fb, okb := numOf(b.V)
	if oka && okb {
		return fa < fb
	}
	return strings.ToLower(a.Text()) < strings.ToLower(b.Text())
}

func numOf(v any) (float64, bool) {
	switch x := v.(type) {
	case int64:
		return float64(x), true
	case int:
		return float64(x), true
	case float64:
		return x, true
	}
	return 0, false
}

// ---------- panels ----------

type panelDef struct {
	ID, Title string
	Ranged    bool
	Build     func(ctx context.Context, a *App, q *Query, r *Report) error
}

var panelOrder []panelDef

func panelByID(id string) (panelDef, bool) {
	for _, p := range panelOrder {
		if p.ID == id {
			return p, true
		}
	}
	return panelDef{}, false
}

// buildReport runs one panel's builder and finishes its tables and charts.
func (a *App) buildReport(ctx context.Context, p panelDef, q *Query, svg bool) (*Report, error) {
	r := &Report{ID: p.ID, Title: p.Title, Range: q.Range, From: q.From.UnixMilli(), To: q.To.UnixMilli(), Ranged: p.Ranged, Made: q.now.UnixMilli()}
	r.RangeText = rangeText(q)
	if !p.Ranged {
		r.RangeText = "now"
	}
	if err := p.Build(ctx, a, q, r); err != nil {
		return nil, err
	}
	for _, s := range r.Sections {
		if s.Table != nil {
			if s.Table.Rows == nil {
				s.Table.Rows = [][]Cell{}
			}
			if s.Table.stream == nil || !q.Export {
				finishTable(s.Table, q)
			}
		}
		if s.Chart != nil {
			if s.Chart.Unit != "n" && s.Chart.Unit != "bytes" && s.Chart.Step >= 60000 {
				s.Chart.cutAfter(a.measuredUntil(q))
			}
			s.Chart.W = chartWide
			if s.Half {
				s.Chart.W = chartHalf
			}
			if svg {
				s.Chart.SVG = chartSVG(s.Chart)
			}
		}
		if s.Map != nil && svg {
			s.Map.SVG = a.mapSVG(s.Map)
		}
	}
	if r.Sections == nil {
		r.Sections = []*Section{}
	}
	return r, nil
}

// useRollups tells whether a range reaches past the raw tables.
func (a *App) useRollups(q *Query) bool {
	return a.rawOld(q) || q.To.Sub(q.From) > rawSpan
}

// measuredUntil is up to when the measurements of a range are complete: the
// minute still running is stored when it ends, the hourly totals follow later.
func (a *App) measuredUntil(q *Query) int64 {
	end := min(q.To.UnixMilli(), q.now.Truncate(time.Minute).UnixMilli())
	if a.useRollups(q) {
		end = min(end, a.st.rolledUntil(q.now))
	}
	return end
}

// rawSpan is the longest range counted from single events. A busy firewall
// logs millions of entries a day: past this, charts and totals come from the
// hourly totals (rebuilt every 10 minutes), which takes milliseconds, not minutes.
const rawSpan = 6 * time.Hour

// rawOld tells whether the range starts before the single events kept.
func (a *App) rawOld(q *Query) bool {
	return q.From.Before(q.now.Add(-a.st.retention).Add(time.Hour))
}

// nameFor gives a device's name, taking the lock itself.
func (a *App) nameFor(ip string) string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.fwIPs[ip] {
		return "OPNsense (this firewall)"
	}
	return a.nameOf(ip)
}
