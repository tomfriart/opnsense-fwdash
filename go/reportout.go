package main

// Writers for exports: CSV (one table), ZIP of CSVs (several), TXT and HTML.

import (
	"archive/zip"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"html"
	"io"
	"math"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	htmlMaxRows  = 5000 // rows per table in an HTML report; the CSV has all
	txtWidthFrom = 1000 // TXT columns are as wide as the widest of the first rows
	txtMaxCell   = 80
)

var errEnough = errors.New("enough rows")

// eachRow gives a table's rows, streamed from the database for exports.
func eachRow(ctx context.Context, t *Table, fn func([]Cell) error) error {
	if t.stream != nil {
		err := t.stream(ctx, fn)
		if errors.Is(err, errEnough) {
			return nil
		}
		return err
	}
	for _, r := range t.Rows {
		if err := fn(r); err != nil {
			if errors.Is(err, errEnough) {
				return nil
			}
			return err
		}
	}
	return nil
}

func csvHeader(t *Table) []string {
	var h []string
	for _, c := range t.Cols {
		h = append(h, c.Name)
		if c.Sub != "" {
			h = append(h, c.Sub)
		}
	}
	return h
}

func csvRow(t *Table, r []Cell) []string {
	var out []string
	for i, c := range t.Cols {
		var cell Cell
		if i < len(r) {
			cell = r[i]
		}
		out = append(out, csvSafe(cell.Raw()))
		if c.Sub != "" {
			out = append(out, csvSafe(cell.N))
		}
	}
	return out
}

func writeTableCSV(ctx context.Context, w io.Writer, t *Table) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(csvHeader(t)); err != nil {
		return err
	}
	err := eachRow(ctx, t, func(r []Cell) error { return cw.Write(csvRow(t, r)) })
	cw.Flush()
	if err != nil {
		return err
	}
	return cw.Error()
}

// chartTable turns a chart into a table: one row per point.
func chartTable(c *Chart) *Table {
	fillColors(c)
	unit := map[string]string{"bps": "bits/s", "bytes": "bytes", "ms": "ms", "pct": "%", "n": "count"}[c.Unit]
	t := &Table{ID: c.ID, Cols: []Col{{Name: "Time"}}}
	for _, s := range c.Series {
		name := s.Name
		if unit != "" {
			name += " (" + unit + ")"
		}
		t.Cols = append(t.Cols, Col{Name: name, Num: true})
	}
	for i, ts := range c.T {
		row := []Cell{timeC(ts)}
		for _, s := range c.Series {
			v := 0.0
			if i < len(s.V) {
				v = s.V[i]
			}
			row = append(row, Cell{V: math.Round(v*100) / 100, T: fmtUnit(v, c.Unit)})
		}
		t.Rows = append(t.Rows, row)
	}
	t.Total = len(t.Rows)
	return t
}

type namedTable struct {
	name string
	t    *Table
}

func reportTables(r *Report) []namedTable {
	var out []namedTable
	if len(r.Stats) > 0 {
		st := &Table{ID: "summary", Cols: []Col{{Name: "What"}, {Name: "Value"}, {Name: "Detail"}}}
		for _, s := range r.Stats {
			st.Rows = append(st.Rows, []Cell{txtC(s.Label), txtC(s.Value), txtC(s.Sub)})
		}
		out = append(out, namedTable{r.ID + "-summary", st})
	}
	for _, s := range r.Sections {
		if s.Chart != nil && len(s.Chart.T) > 0 {
			out = append(out, namedTable{r.ID + "-" + s.Chart.ID, chartTable(s.Chart)})
		}
		if s.Table != nil {
			out = append(out, namedTable{r.ID + "-" + s.Table.ID, s.Table})
		}
	}
	return out
}

func writeZip(ctx context.Context, w io.Writer, reps []*Report) error {
	zw := zip.NewWriter(w)
	for _, r := range reps {
		for _, nt := range reportTables(r) {
			f, err := zw.CreateHeader(&zip.FileHeader{Name: nt.name + ".csv", Method: zip.Deflate, Modified: time.Now()})
			if err != nil {
				return err
			}
			if err := writeTableCSV(ctx, f, nt.t); err != nil {
				return err
			}
		}
	}
	return zw.Close()
}

// ---------- TXT ----------

func clipLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

func pad(s string, n int, right bool) string {
	gap := n - utf8.RuneCountInString(s)
	if gap <= 0 {
		return s
	}
	if right {
		return strings.Repeat(" ", gap) + s
	}
	return s + strings.Repeat(" ", gap)
}

func txtCells(t *Table, r []Cell) []string {
	var out []string
	for i, c := range t.Cols {
		var cell Cell
		if i < len(r) {
			cell = r[i]
		}
		out = append(out, clipLine(cell.Text(), txtMaxCell))
		if c.Sub != "" {
			out = append(out, clipLine(cell.N, txtMaxCell))
		}
	}
	return out
}

func writeTxtTable(ctx context.Context, w io.Writer, t *Table) error {
	head := csvHeader(t)
	var right []bool
	for _, c := range t.Cols {
		right = append(right, c.Num)
		if c.Sub != "" {
			right = append(right, false)
		}
	}
	width := make([]int, len(head))
	for i, h := range head {
		width[i] = utf8.RuneCountInString(h)
	}
	var buf [][]string
	line := func(cells []string) string {
		var b strings.Builder
		for i, s := range cells {
			if i > 0 {
				b.WriteString("  ")
			}
			b.WriteString(pad(s, width[i], right[i]))
		}
		return strings.TrimRight(b.String(), " ") + "\n"
	}
	started := false
	flush := func() error {
		if !started {
			started = true
			if _, err := io.WriteString(w, line(head)); err != nil {
				return err
			}
			sep := make([]string, len(head))
			for i := range sep {
				sep[i] = strings.Repeat("-", width[i])
			}
			if _, err := io.WriteString(w, line(sep)); err != nil {
				return err
			}
		}
		for _, r := range buf {
			if _, err := io.WriteString(w, line(r)); err != nil {
				return err
			}
		}
		buf = buf[:0]
		return nil
	}
	n := 0
	err := eachRow(ctx, t, func(r []Cell) error {
		cells := txtCells(t, r)
		n++
		if n <= txtWidthFrom {
			for i, s := range cells {
				width[i] = max(width[i], utf8.RuneCountInString(s))
			}
			buf = append(buf, cells)
			if n == txtWidthFrom {
				return flush()
			}
			return nil
		}
		_, err := io.WriteString(w, line(cells))
		return err
	})
	if err != nil {
		return err
	}
	if n == 0 {
		empty := t.Empty
		if empty == "" {
			empty = "Nothing in this range."
		}
		_, err := io.WriteString(w, "("+empty+")\n")
		return err
	}
	return flush()
}

var sparkRunes = []rune("▁▂▃▄▅▆▇█")

func txtSpark(v []float64, width int) string {
	if len(v) == 0 {
		return ""
	}
	// keep the peaks when there are more points than characters
	step := int(math.Ceil(float64(len(v)) / float64(width)))
	var pts []float64
	maxV := 0.0
	for i := 0; i < len(v); i += step {
		m := 0.0
		for j := i; j < min(i+step, len(v)); j++ {
			m = math.Max(m, v[j])
		}
		pts = append(pts, m)
		maxV = math.Max(maxV, m)
	}
	var b strings.Builder
	for _, p := range pts {
		k := 0
		if maxV > 0 {
			k = int(p / maxV * float64(len(sparkRunes)-1))
		}
		b.WriteRune(sparkRunes[k])
	}
	return b.String()
}

func chartSummary(c *Chart, s Series) string {
	peak, sum := 0.0, 0.0
	for _, v := range s.V {
		peak = math.Max(peak, v)
		sum += v
	}
	switch c.Unit {
	case "bytes", "n":
		return "total " + fmtUnit(sum, c.Unit) + ", peak " + fmtUnit(peak, c.Unit)
	}
	avg := 0.0
	if len(s.V) > 0 {
		avg = sum / float64(len(s.V))
	}
	return "average " + fmtUnit(avg, c.Unit) + ", peak " + fmtUnit(peak, c.Unit)
}

func writeTXT(ctx context.Context, w io.Writer, reps []*Report) error {
	var err error
	p := func(format string, a ...any) {
		if err == nil {
			_, err = fmt.Fprintf(w, format, a...)
		}
	}
	for i, r := range reps {
		if i > 0 {
			p("\n\n")
		}
		bar := strings.Repeat("=", 72)
		p("%s\n%s\n%s\n%s\n", bar, r.Title, txtRange(r), bar)
		if len(r.Stats) > 0 {
			p("\n")
			for _, s := range r.Stats {
				if s.Sub != "" {
					p("%s: %s (%s)\n", s.Label, s.Value, s.Sub)
				} else {
					p("%s: %s\n", s.Label, s.Value)
				}
			}
		}
		for _, n := range r.Notes {
			p("\nNote: %s\n", n)
		}
		for _, s := range r.Sections {
			if s.Title != "" {
				p("\n--- %s ---\n", s.Title)
			} else {
				p("\n")
			}
			if s.Note != "" {
				p("%s\n", s.Note)
			}
			for _, st := range s.Stats {
				p("%s: %s\n", st.Label, st.Value)
			}
			if c := s.Chart; c != nil && len(c.T) > 0 {
				fillColors(c)
				nameW := 0
				for _, se := range c.Series {
					nameW = max(nameW, utf8.RuneCountInString(clipLine(se.Name, 32)))
				}
				for _, se := range c.Series {
					p("%s  %s  %s\n", pad(clipLine(se.Name, 32), nameW, false), txtSpark(se.V, 48), chartSummary(c, se))
				}
				p("(%s to %s, one step = %s)\n", time.UnixMilli(c.T[0]).Format("2 Jan 15:04"), time.UnixMilli(c.T[len(c.T)-1]+c.Step).Format("2 Jan 15:04"), time.Duration(c.Step)*time.Millisecond)
			}
			if m := s.Map; m != nil {
				p("(map: see the table of countries)\n")
			}
			if s.Table != nil {
				if err == nil {
					err = writeTxtTable(ctx, w, s.Table)
				}
				if s.Table.stream == nil && s.Table.Total > len(s.Table.Rows) {
					p("(%s of %s rows)\n", fmtNum(int64(len(s.Table.Rows))), fmtNum(int64(s.Table.Total)))
				}
			}
		}
	}
	p("\nMade by fwdash on %s\n", time.Now().Format("Mon 2 Jan 2006 15:04"))
	return err
}

func txtRange(r *Report) string {
	if !r.Ranged {
		return "As of " + time.UnixMilli(r.To).Format("Mon 2 Jan 2006 15:04")
	}
	return fmt.Sprintf("%s · %s – %s", r.RangeText, time.UnixMilli(r.From).Format("Mon 2 Jan 2006 15:04"), time.UnixMilli(r.To).Format("Mon 2 Jan 2006 15:04"))
}

// ---------- HTML ----------

const reportCSS = `
:root{--ink:#0f172a;--soft:#475569;--mute:#64748b;--line:#e2e8f0;--card:#f8fafc;--acc:#0369a1}
*{box-sizing:border-box}
body{margin:0;font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:var(--ink);background:#fff}
.wrap{max-width:1180px;margin:0 auto;padding:32px 28px 60px}
header.top{display:flex;justify-content:space-between;align-items:flex-end;gap:16px;border-bottom:3px solid var(--ink);padding-bottom:14px;margin-bottom:24px}
header.top .brand{font-weight:700;letter-spacing:.06em;text-transform:uppercase;font-size:12px;color:var(--acc)}
header.top h1{margin:2px 0 0;font-size:28px;line-height:1.2}
header.top .meta{color:var(--soft);font-size:13px;text-align:right}
nav.toc{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 18px;margin-bottom:28px;columns:2;font-size:13px}
nav.toc a{color:var(--acc);text-decoration:none;display:block;padding:2px 0}
section.panel{margin:0 0 40px}
section.panel>h2{font-size:21px;margin:0;padding-bottom:4px}
.range{color:var(--soft);font-size:13px;margin-bottom:14px}
.stats{display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));gap:10px;margin:12px 0 18px}
.stat{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:10px 14px}
.stat .l{font-size:12px;color:var(--mute);text-transform:uppercase;letter-spacing:.04em}
.stat .v{font-size:22px;font-weight:650;font-variant-numeric:tabular-nums;line-height:1.3;overflow-wrap:anywhere}
.stat .s{font-size:12px;color:var(--soft)}
.note{background:#fffbeb;border:1px solid #fde68a;border-radius:8px;padding:8px 12px;font-size:13px;color:#78350f;margin:8px 0}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:20px}
.sec{margin:18px 0 6px;min-width:0}
.sec h3{font-size:15px;margin:0 0 6px}
.sec .snote{color:var(--soft);font-size:12.5px;margin:-2px 0 8px}
.chart svg{width:100%;height:auto;display:block}
.map svg{width:100%;height:auto;display:block}
.legend{display:flex;flex-wrap:wrap;gap:6px 14px;font-size:12px;color:var(--soft);margin:4px 0 0}
.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px;vertical-align:-1px}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th{text-align:left;font-weight:600;color:var(--soft);border-bottom:2px solid var(--line);padding:6px 8px;white-space:nowrap}
td{border-bottom:1px solid var(--line);padding:5px 8px;vertical-align:top;overflow-wrap:anywhere}
tbody tr:nth-child(even) td{background:#fbfdff}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
td.ip,td.time{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;white-space:nowrap}
td .n{display:block;color:var(--mute);font-family:system-ui,sans-serif;font-size:11.5px}
.tag{display:inline-block;padding:0 7px;border-radius:999px;font-size:11.5px;font-weight:600;white-space:nowrap}
.tag-red,.k-block,.sev-High{background:#fee2e2;color:#991b1b}
.tag-yel,.sev-Med{background:#fef3c7;color:#92400e}
.tag-grn,.k-pass{background:#dcfce7;color:#166534}
.tag-gry,.sev-Low{background:#f1f5f9;color:#475569}
.tag-blu{background:#e0f2fe;color:#075985}
.empty{color:var(--mute);font-style:italic;padding:8px 0}
.more{color:var(--soft);font-size:12px;margin-top:6px}
footer{color:var(--mute);font-size:12px;border-top:1px solid var(--line);padding-top:10px;margin-top:40px}
@media (max-width:800px){.grid2{grid-template-columns:1fr}nav.toc{columns:1}}
@media print{
  .wrap{max-width:none;padding:0}
  section.panel{break-before:page}
  section.panel:first-of-type{break-before:auto}
  nav.toc{break-after:page}
  thead{display:table-header-group}
  tr,.stat,.chart{break-inside:avoid}
  tbody tr:nth-child(even) td{background:none}
}
`

func esc(s string) string { return html.EscapeString(s) }

func htmlCell(col Col, c Cell) string {
	cls := ""
	switch {
	case col.Num:
		cls = ` class="num"`
	case c.K == "ip":
		cls = ` class="ip"`
	case c.K == "time":
		cls = ` class="time"`
	}
	text := esc(c.Text())
	switch {
	case strings.HasPrefix(c.K, "tag-"):
		text = `<span class="tag ` + esc(c.K) + `">` + text + `</span>`
	case c.K == "act":
		text = `<span class="tag k-` + esc(strings.ToLower(c.Text())) + `">` + esc(strings.ToUpper(c.Text())) + `</span>`
	case c.K == "sev":
		text = `<span class="tag sev-` + esc(c.Text()) + `">` + text + `</span>`
	}
	if len(c.S) > 1 {
		text += " " + sparkSVG(c.S)
	}
	if c.N != "" {
		text += `<span class="n">` + esc(c.N) + `</span>`
	}
	return "<td" + cls + ">" + text + "</td>"
}

func writeHTMLTable(ctx context.Context, w io.Writer, t *Table) error {
	var b strings.Builder
	b.WriteString("<table><thead><tr>")
	for _, c := range t.Cols {
		if c.Num {
			b.WriteString(`<th class="num">` + esc(c.Name) + "</th>")
		} else {
			b.WriteString("<th>" + esc(c.Name) + "</th>")
		}
	}
	b.WriteString("</tr></thead><tbody>\n")
	if _, err := io.WriteString(w, b.String()); err != nil {
		return err
	}
	n := 0
	err := eachRow(ctx, t, func(r []Cell) error {
		if n >= htmlMaxRows {
			return errEnough
		}
		n++
		var rb strings.Builder
		rb.WriteString("<tr>")
		for i, c := range t.Cols {
			var cell Cell
			if i < len(r) {
				cell = r[i]
			}
			rb.WriteString(htmlCell(c, cell))
		}
		rb.WriteString("</tr>\n")
		_, err := io.WriteString(w, rb.String())
		return err
	})
	if err != nil {
		return err
	}
	tail := "</tbody></table>"
	if n == 0 {
		empty := t.Empty
		if empty == "" {
			empty = "Nothing in this range."
		}
		tail += `<div class="empty">` + esc(empty) + `</div>`
	}
	total := max(t.Total, n)
	if total > n {
		tail += `<div class="more">Showing ` + fmtNum(int64(n)) + ` of ` + fmtNum(int64(total)) + ` rows. The CSV export has all of them.</div>`
	}
	_, err = io.WriteString(w, tail+"\n")
	return err
}

func legendHTML(c *Chart) string {
	fillColors(c)
	var b strings.Builder
	b.WriteString(`<div class="legend">`)
	for _, s := range c.Series {
		style := "background:" + s.Color
		if s.Line && c.Kind != "line" {
			style = "background:none;border-top:2px dashed " + s.Color + ";height:0"
		}
		b.WriteString(`<span><i style="` + style + `"></i>` + esc(s.Name) + ` · ` + esc(chartSummary(c, s)) + `</span>`)
	}
	b.WriteString(`</div>`)
	return b.String()
}

func writeHTML(ctx context.Context, w io.Writer, reps []*Report, title string) error {
	var err error
	put := func(s string) {
		if err == nil {
			_, err = io.WriteString(w, s)
		}
	}
	now := time.Now()
	put(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>` + esc(title) + `</title><style>` + reportCSS + `</style></head><body><div class="wrap">`)
	sub := ""
	if len(reps) > 0 && reps[0].Ranged {
		sub = txtRange(reps[0])
	}
	put(`<header class="top"><div><div class="brand">fwdash · OPNsense report</div><h1>` + esc(title) + `</h1></div><div class="meta">` + esc(sub) + `<br>Made ` + esc(now.Format("Mon 2 Jan 2006 15:04")) + `</div></header>`)
	if len(reps) > 1 {
		put(`<nav class="toc">`)
		for _, r := range reps {
			put(`<a href="#p-` + esc(r.ID) + `">` + esc(r.Title) + `</a>`)
		}
		put(`</nav>`)
	}
	for _, r := range reps {
		put(`<section class="panel" id="p-` + esc(r.ID) + `"><h2>` + esc(r.Title) + `</h2><div class="range">` + esc(txtRange(r)) + `</div>`)
		if len(r.Stats) > 0 {
			put(`<div class="stats">`)
			for _, s := range r.Stats {
				style := ""
				if s.Color != "" {
					style = ` style="color:` + esc(s.Color) + `"`
				}
				put(`<div class="stat"><div class="l">` + esc(s.Label) + `</div><div class="v"` + style + `>` + esc(s.Value) + `</div>`)
				if s.Sub != "" {
					put(`<div class="s">` + esc(s.Sub) + `</div>`)
				}
				put(`</div>`)
			}
			put(`</div>`)
		}
		for _, n := range r.Notes {
			put(`<div class="note">` + esc(n) + `</div>`)
		}
		inGrid := false
		for _, s := range r.Sections {
			if s.Half && !inGrid {
				put(`<div class="grid2">`)
				inGrid = true
			} else if !s.Half && inGrid {
				put(`</div>`)
				inGrid = false
			}
			put(`<div class="sec">`)
			if s.Title != "" {
				put(`<h3>` + esc(s.Title) + `</h3>`)
			}
			if s.Note != "" {
				put(`<div class="snote">` + esc(s.Note) + `</div>`)
			}
			if len(s.Stats) > 0 {
				put(`<div class="stats">`)
				for _, st := range s.Stats {
					put(`<div class="stat"><div class="l">` + esc(st.Label) + `</div><div class="v">` + esc(st.Value) + `</div></div>`)
				}
				put(`</div>`)
			}
			if c := s.Chart; c != nil && len(c.T) > 0 {
				if c.SVG == "" {
					c.SVG = chartSVG(c)
				}
				put(`<div class="chart">` + c.SVG + `</div>` + legendHTML(c))
			}
			if m := s.Map; m != nil {
				legend := `<span><i style="background:#38bdf8"></i>` + esc(m.Label) + `</span><span><i style="background:repeating-linear-gradient(45deg,#fff 0 1.5px,#38bdf8 1.5px 4px)"></i>blocked by a GeoIP rule (striped)</span>`
				if m.Show["b"] {
					legend += `<span><i style="background:#f43f5e;border-radius:50%"></i>blocks (dot size: how many)</span>`
				}
				if m.Show["t"] {
					legend += `<span><i style="background:#f97316;clip-path:polygon(50% 0,100% 100%,0 100%)"></i>threats: high</span><span><i style="background:#f59e0b;clip-path:polygon(50% 0,100% 100%,0 100%)"></i>medium</span><span><i style="background:#facc15;clip-path:polygon(50% 0,100% 100%,0 100%)"></i>low (countries with medium or high are outlined)</span>`
				}
				put(`<div class="map">` + m.SVG + `</div><div class="legend">` + legend + `</div>`)
			}
			if s.Table != nil && err == nil {
				err = writeHTMLTable(ctx, w, s.Table)
			}
			put(`</div>`)
		}
		if inGrid {
			put(`</div>`)
		}
		put(`</section>`)
	}
	put(`<footer>Made by fwdash from your OPNsense data on ` + esc(now.Format("Mon 2 Jan 2006 15:04:05")) + `. Times are local to the fwdash server.</footer></div></body></html>`)
	return err
}
