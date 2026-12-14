package main

// SVG for reports and big views: time charts, sparklines and the world map.
// Drawn once here, so the big view and the HTML export look the same. No
// xmlns and no outside references: the SVG is placed inline in HTML.

import (
	"encoding/json"
	"fmt"
	"html"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

var palette = []string{"#38bdf8", "#a78bfa", "#fb923c", "#34d399", "#f472b6", "#facc15", "#2dd4bf", "#c084fc"}

const otherColor = "#64748b"

// geometry of a chart, in viewBox units (the view reads these from data-*)
const (
	chartWide = 1200 // a chart across the page
	chartHalf = 600  // a chart in half a row
	chartH    = 240
	chartX0   = 72
	chartY0   = 10
	chartY1   = 214
)

func seriesColor(c *Chart, i int) string {
	s := c.Series[i]
	if s.Color != "" {
		return s.Color
	}
	if s.Name == "Other" || s.Name == "other" {
		return otherColor
	}
	return palette[i%len(palette)]
}

// fillColors gives every series its colour, so legends and SVG agree.
func fillColors(c *Chart) {
	for i := range c.Series {
		c.Series[i].Color = seriesColor(c, i)
	}
}

func niceMaxF(v float64) float64 {
	if v <= 0 {
		return 1
	}
	p := math.Pow(10, math.Floor(math.Log10(v)))
	for _, m := range []float64{1, 2, 2.5, 5, 10} {
		if m*p >= v {
			return m * p
		}
	}
	return 10 * p
}

func fmtUnit(v float64, unit string) string {
	switch unit {
	case "bps":
		return fmtBps(int64(v))
	case "bytes":
		return fmtBytes(int64(v))
	case "ms":
		return fmt.Sprintf("%.0f ms", v)
	case "pct":
		return fmt.Sprintf("%.1f%%", v)
	}
	if v >= 10000 {
		return fmt.Sprintf("%.0fk", v/1000)
	}
	if v != math.Trunc(v) {
		return fmt.Sprintf("%.1f", v)
	}
	return fmtNum(int64(v))
}

func timeTick(ts int64, span time.Duration) string {
	t := time.UnixMilli(ts)
	switch {
	case span <= 26*time.Hour:
		return t.Format("15:04")
	case span <= 8*24*time.Hour:
		return t.Format("Mon 15:04")
	case span <= 120*24*time.Hour:
		return t.Format("2 Jan")
	}
	return t.Format("Jan 2006")
}

// chartSVG draws a stacked area, stacked bar or line chart.
func chartSVG(c *Chart) string {
	fillColors(c)
	n := len(c.T)
	if n == 0 {
		return ""
	}
	stack := make([]float64, n)
	maxV := 0.0
	for _, s := range c.Series {
		for i := 0; i < n && i < len(s.V); i++ {
			if s.Line || c.Kind == "line" {
				maxV = math.Max(maxV, s.V[i])
			} else {
				stack[i] += s.V[i]
				maxV = math.Max(maxV, stack[i])
			}
		}
	}
	top := niceMaxF(maxV * 1.05)
	chartW := c.W
	if chartW == 0 {
		chartW = chartWide
	}
	chartX1 := chartW - 10
	w := float64(chartX1-chartX0) / float64(n)
	X := func(i int) float64 { return chartX0 + (float64(i)+0.5)*w }
	Y := func(v float64) float64 { return chartY1 - v/top*(chartY1-chartY0) }
	var b strings.Builder
	t1 := c.T[n-1] + c.Step
	fmt.Fprintf(&b, `<svg class="rchart" viewBox="0 0 %d %d" role="img" data-x0="%d" data-x1="%d" data-n="%d" data-t0="%d" data-t1="%d" data-step="%d">`,
		chartW, chartH, chartX0, chartX1, n, c.T[0], t1, c.Step)
	// grid and y labels
	for _, f := range []float64{0, 0.25, 0.5, 0.75, 1} {
		y := Y(top * f)
		fmt.Fprintf(&b, `<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="#94a3b8" stroke-opacity=".22" vector-effect="non-scaling-stroke"/>`, chartX0, y, chartX1, y)
		fmt.Fprintf(&b, `<text x="%d" y="%.1f" text-anchor="end" font-size="11" fill="#94a3b8">%s</text>`, chartX0-6, y+4, html.EscapeString(fmtUnit(top*f, c.Unit)))
	}
	span := time.Duration(t1-c.T[0]) * time.Millisecond
	ticks := 6
	if n < ticks {
		ticks = n
	}
	for k := 0; k < ticks; k++ {
		i := 0
		if ticks > 1 {
			i = k * (n - 1) / (ticks - 1)
		}
		anchor := "middle"
		if k == 0 {
			anchor = "start"
		} else if k == ticks-1 && ticks > 1 {
			anchor = "end"
		}
		x := X(i)
		if anchor == "start" {
			x = float64(chartX0)
		} else if anchor == "end" {
			x = float64(chartX1)
		}
		fmt.Fprintf(&b, `<text x="%.1f" y="%d" text-anchor="%s" font-size="11" fill="#94a3b8">%s</text>`, x, chartH-6, anchor, html.EscapeString(timeTick(c.T[i], span)))
	}
	acc := make([]float64, n)
	for si, s := range c.Series {
		if s.Line || c.Kind == "line" {
			continue
		}
		lo := append([]float64(nil), acc...)
		has := false
		for i := 0; i < n && i < len(s.V); i++ {
			acc[i] += s.V[i]
			has = has || s.V[i] != 0
		}
		if !has {
			continue
		}
		col := seriesColor(c, si)
		if c.Kind == "bar" || n == 1 {
			fmt.Fprintf(&b, `<g fill="%s">`, col)
			for i := 0; i < n; i++ {
				if acc[i] == lo[i] {
					continue
				}
				fmt.Fprintf(&b, `<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f"/>`, X(i)-w*0.4, Y(acc[i]), math.Max(w*0.8, 0.6), Y(lo[i])-Y(acc[i]))
			}
			b.WriteString(`</g>`)
			continue
		}
		var d strings.Builder
		for i := 0; i < n; i++ {
			cmd := "L"
			if i == 0 {
				cmd = "M"
			}
			fmt.Fprintf(&d, "%s%.1f,%.1f", cmd, X(i), Y(acc[i]))
		}
		for i := n - 1; i >= 0; i-- {
			fmt.Fprintf(&d, "L%.1f,%.1f", X(i), Y(lo[i]))
		}
		fmt.Fprintf(&b, `<path d="%sZ" fill="%s" fill-opacity=".8"/>`, d.String(), col)
	}
	for si, s := range c.Series {
		if !(s.Line || c.Kind == "line") || len(s.V) == 0 {
			continue
		}
		var d strings.Builder
		for i := 0; i < n && i < len(s.V); i++ {
			cmd := "L"
			if i == 0 {
				cmd = "M"
			}
			fmt.Fprintf(&d, "%s%.1f,%.1f", cmd, X(i), Y(s.V[i]))
		}
		dash := ""
		col := seriesColor(c, si)
		if s.Line && c.Kind != "line" {
			dash = ` stroke-dasharray="5 4"`
		}
		fmt.Fprintf(&b, `<path d="%s" fill="none" stroke="%s" stroke-width="1.6"%s vector-effect="non-scaling-stroke"/>`, d.String(), col, dash)
	}
	b.WriteString(`</svg>`)
	return b.String()
}

// sparkSVG is a small line of values for a table cell.
func sparkSVG(v []float64) string {
	if len(v) < 2 {
		return ""
	}
	maxV := 0.0
	for _, x := range v {
		maxV = math.Max(maxV, x)
	}
	if maxV == 0 {
		maxV = 1
	}
	var pts strings.Builder
	for i, x := range v {
		fmt.Fprintf(&pts, "%.1f,%.1f ", float64(i)/float64(len(v)-1)*100, 19-x/maxV*18)
	}
	return `<svg class="spark" viewBox="0 0 100 20" preserveAspectRatio="none" width="100" height="20"><polyline points="` + strings.TrimSpace(pts.String()) + `" fill="none" stroke="#38bdf8" stroke-width="1.5" vector-effect="non-scaling-stroke"/></svg>`
}

// ---------- world map ----------

type GeoMap struct {
	Metric  string             `json:"metric"` // bytes or n
	Label   string             `json:"label"`  // what the colour means
	Values  map[string]float64 `json:"values"`
	Blocked []string           `json:"blocked"`
	Dots    []MapDot           `json:"dots"`
	Show    map[string]bool    `json:"-"` // dot kinds drawn in a report: "b", "t"
	SVG     string             `json:"svg,omitempty"`
}

// MapDot is a number of blocks ("b") or threats ("t") at a country's centre
// or, with Loc, at a city (the approximate location of the addresses).
// X and Y are map units (0..1000, 0..470).
type MapDot struct {
	K    string           `json:"k"`
	CC   string           `json:"cc"`
	N    int64            `json:"n"`
	X    float64          `json:"x"`
	Y    float64          `json:"y"`
	Loc  bool             `json:"loc,omitempty"`
	City string           `json:"city,omitempty"`
	IPs  int              `json:"ips,omitempty"`
	Top  []BlockIP        `json:"top,omitempty"`
	Sev  string           `json:"sev,omitempty"` // threats: the worst, High, Med or Low
	By   map[string]int64 `json:"by,omitempty"`  // threats per country: how many of each severity
}

// a warning sign of radius 1 around 0,0, and its "!"
const (
	warnPath = "M0 -1.15L1.05 .7H-1.05Z"
	warnMark = "M-.1 -.55H.1L.07 .12H-.07ZM0 .28A.11 .11 0 1 0 0 .5A.11 .11 0 1 0 0 .28Z"
)

// SevColor is the colour of a threat level: high orange-red, medium amber, low yellow.
func SevColor(sev string) string {
	switch sev {
	case "High":
		return "#f97316"
	case "Med":
		return "#f59e0b"
	}
	return "#facc15"
}

// threatSplit is " (2 high, 5 low)" for a tooltip.
func threatSplit(by map[string]int64) string {
	var p []string
	for _, l := range []string{"High", "Med", "Low"} {
		if by[l] > 0 {
			p = append(p, fmtNum(by[l])+" "+sevWord[l])
		}
	}
	if len(p) == 0 {
		return ""
	}
	return html.EscapeString(" (" + strings.Join(p, ", ") + ")")
}

func lonLatXY(lat, lon float64) (float64, float64) {
	return (lon + 180) / 360 * mapW, (84 - lat) / 142 * mapH
}

type countryShape struct {
	cc, name, d string
	cx, cy      float64 // centre of the largest part, for the dots
	area        float64 // size of that part
}

// shapeCenter is where a country's dot goes, in map units.
func shapeCenter(cc string) (x, y float64, ok bool) {
	shapesOnce.Do(loadShapes)
	for _, s := range shapes {
		if s.cc == cc {
			return s.cx, s.cy, s.cx != 0 || s.cy != 0
		}
	}
	return 0, 0, false
}

var (
	shapesOnce sync.Once
	shapes     []countryShape
)

const mapW, mapH = 1000, 470

func loadShapes() {
	var topo struct {
		Transform struct {
			Scale     [2]float64 `json:"scale"`
			Translate [2]float64 `json:"translate"`
		} `json:"transform"`
		Arcs    [][][2]float64 `json:"arcs"`
		Objects struct {
			Countries struct {
				Geometries []struct {
					ID   string          `json:"id"`
					Type string          `json:"type"`
					Arcs json.RawMessage `json:"arcs"`
				} `json:"geometries"`
			} `json:"countries"`
		} `json:"objects"`
	}
	var iso map[string][2]string
	root := env("STATIC_DIR", "/static")
	tb, err1 := os.ReadFile(filepath.Join(root, "geo", "countries-110m.json"))
	ib, err2 := os.ReadFile(filepath.Join(root, "geo", "iso.json"))
	if err1 != nil || err2 != nil || json.Unmarshal(tb, &topo) != nil || json.Unmarshal(ib, &iso) != nil {
		return
	}
	sx, sy := topo.Transform.Scale[0], topo.Transform.Scale[1]
	tx, ty := topo.Transform.Translate[0], topo.Transform.Translate[1]
	arcs := make([][][2]float64, len(topo.Arcs))
	for i, a := range topo.Arcs {
		x, y := 0.0, 0.0
		pts := make([][2]float64, len(a))
		for j, p := range a {
			x += p[0]
			y += p[1]
			pts[j] = [2]float64{(x*sx + tx + 180) / 360 * mapW, (84 - (y*sy + ty)) / 142 * mapH}
		}
		arcs[i] = pts
	}
	ring := func(idx []int) [][2]float64 {
		var out [][2]float64
		for k, i := range idx {
			var a [][2]float64
			if i < 0 {
				src := arcs[^i]
				a = make([][2]float64, len(src))
				for j := range src {
					a[j] = src[len(src)-1-j]
				}
			} else {
				a = arcs[i]
			}
			if k > 0 && len(a) > 0 {
				a = a[1:]
			}
			out = append(out, a...)
		}
		return out
	}
	for _, g := range topo.Objects.Countries.Geometries {
		if g.ID == "010" { // Antarctica
			continue
		}
		v, ok := iso[g.ID]
		if !ok {
			continue
		}
		var polys [][][]int
		if g.Type == "Polygon" {
			var p [][]int
			if json.Unmarshal(g.Arcs, &p) == nil {
				polys = [][][]int{p}
			}
		} else if g.Type == "MultiPolygon" {
			json.Unmarshal(g.Arcs, &polys)
		}
		var d strings.Builder
		var cx, cy, bestA float64
		for _, poly := range polys {
			for ri, r := range poly {
				var prev *[2]float64
				pts := ring(r)
				if ri == 0 && len(pts) > 0 { // the outer ring: its box, for the centre
					x0, x1, y0, y1 := pts[0][0], pts[0][0], pts[0][1], pts[0][1]
					for _, p := range pts {
						x0, x1, y0, y1 = math.Min(x0, p[0]), math.Max(x1, p[0]), math.Min(y0, p[1]), math.Max(y1, p[1])
					}
					if a := (x1 - x0) * (y1 - y0); a > bestA && x1-x0 < 500 {
						bestA, cx, cy = a, (x0+x1)/2, (y0+y1)/2
					}
				}
				for _, p := range pts {
					cmd := "M"
					if prev != nil && math.Abs(p[0]-prev[0]) < 500 {
						cmd = "L"
					}
					fmt.Fprintf(&d, "%s%.1f,%.1f", cmd, p[0], p[1])
					q := p
					prev = &q
				}
				d.WriteString("Z")
			}
		}
		shapes = append(shapes, countryShape{cc: v[0], name: v[1], d: d.String(), cx: cx, cy: cy, area: bestA})
	}
	shapes = mergeShapes(shapes)
}

// mapSVG colours countries by value (log scale) and hatches blocked ones.
func (a *App) mapSVG(m *GeoMap) string {
	shapesOnce.Do(loadShapes)
	if len(shapes) == 0 {
		return ""
	}
	maxV := 0.0
	for _, v := range m.Values {
		maxV = math.Max(maxV, v)
	}
	blocked := map[string]bool{}
	for _, cc := range m.Blocked {
		blocked[cc] = true
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<svg class="rmap" viewBox="0 0 %d %d" role="img"><defs><pattern id="rhatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="2.2" height="6" fill="#f43f5e"/></pattern></defs>`, mapW, mapH)
	for _, s := range shapes {
		v := m.Values[s.cc]
		fill, op := "#94a3b8", 0.18
		if v > 0 && maxV > 0 {
			fill = "#38bdf8"
			op = 0.25 + 0.75*math.Log1p(v)/math.Log1p(maxV)
		}
		val := "no traffic"
		if v > 0 {
			if m.Metric == "bytes" {
				val = fmtBytes(int64(v))
			} else {
				val = fmtNum(int64(v)) + " " + m.Label
			}
		}
		title := s.name + ": " + val
		if blocked[s.cc] {
			title += " · blocked by GeoIP"
		}
		fmt.Fprintf(&b, `<path data-cc="%s" d="%s" fill="%s" fill-opacity="%.2f" stroke="#0f172a" stroke-opacity=".35" stroke-width=".4"><title>%s</title></path>`, s.cc, s.d, fill, op, html.EscapeString(title))
		if blocked[s.cc] {
			fmt.Fprintf(&b, `<path d="%s" fill="url(#rhatch)" opacity=".3" pointer-events="none"/>`, s.d)
		}
	}
	// countries with threats: outlined in the colour of the worst
	if m.Show["t"] {
		for _, d := range m.Dots {
			if d.K != "t" || d.Loc || d.Sev == "Low" {
				continue
			}
			for _, s := range shapes {
				if s.cc == d.CC {
					fmt.Fprintf(&b, `<path class="thr-c" d="%s" fill="%s" fill-opacity=".15" stroke="%s" stroke-width="1.2" pointer-events="none"/>`, s.d, SevColor(d.Sev), SevColor(d.Sev))
				}
			}
		}
	}
	// country dots: red for blocks, a warning sign for threats, on top
	for _, k := range []string{"b", "t"} {
		if !m.Show[k] {
			continue
		}
		var top int64 = 1
		for _, d := range m.Dots {
			if d.K == k && !d.Loc && d.N > top {
				top = d.N
			}
		}
		for _, d := range m.Dots {
			if d.K != k || d.Loc {
				continue
			}
			r := 2.5 + 7*math.Sqrt(float64(d.N)/float64(top))
			what := "blocks"
			if k == "t" {
				what = "threats"
			}
			tip := html.EscapeString(ccTitle(d.CC) + ": " + fmtNum(d.N) + " " + what)
			if k == "b" {
				fmt.Fprintf(&b, `<circle cx="%.1f" cy="%.1f" r="%.1f" fill="#f43f5e" fill-opacity=".85" stroke="#fff" stroke-width=".6"><title>%s</title></circle>`, d.X, d.Y, r, tip)
			} else {
				s := 5 + 4*math.Sqrt(float64(d.N)/float64(top))
				fmt.Fprintf(&b, `<g class="thr" transform="translate(%.1f %.1f) scale(%.2f)"><title>%s</title><path d="`+warnPath+`" fill="%s" stroke="#0f172a" stroke-width="%.2f" stroke-linejoin="round"/><path d="`+warnMark+`" fill="#0f172a"/></g>`, d.X, d.Y, s, tip+threatSplit(d.By), SevColor(d.Sev), 1/s)
			}
		}
	}
	b.WriteString(`</svg>`)
	return b.String()
}

// mergeShapes makes one shape per country: Australia, for one, also comes
// as its island territories. The centre is that of the largest part, so a
// country's dot does not land on a small island.
func mergeShapes(in []countryShape) []countryShape {
	at := map[string]int{}
	var out []countryShape
	for _, s := range in {
		i, ok := at[s.cc]
		if !ok {
			at[s.cc] = len(out)
			out = append(out, s)
			continue
		}
		o := &out[i]
		o.d += s.d
		if s.area > o.area {
			o.cx, o.cy, o.area = s.cx, s.cy, s.area
			if s.name != "" {
				o.name = s.name
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].cc < out[j].cc })
	return out
}
