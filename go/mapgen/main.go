// Command mapgen draws the world map once, for the page and the reports:
//
//	cd go && go run ./mapgen
//
// It reads countries-50m.json (Natural Earth, public domain, as TopoJSON from
// world-atlas) and writes static/geo/world.json (the page) and world-small.json
// (the reports). It only has to run again when the source, the projection or the
// corrections below change.
//
// Countries follow the ISO codes, because that is what the GeoIP database and
// the FortiGate's geography addresses use.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// The Miller projection: straight meridians, so panning and zooming never skew a
// country, and shapes close to the real ones up to the far north. The map is cut
// at 169° W, in the Bering Strait, which keeps Russia, Fiji and New Zealand whole.
// lonLatXY in go/reportsvg.go and ll in static/js/map.js do the same.
const (
	mapW, mapH = 1000.0, 500.0
	lonLeft    = -169.0
	latTop     = 84.0
)

func miller(lat float64) float64 {
	return 1.25 * math.Log(math.Tan(math.Pi/4+0.4*lat*math.Pi/180))
}

func project(lon, lat float64) pt {
	return pt{math.Mod(lon-lonLeft+720, 360) / 360 * mapW, (miller(latTop) - miller(lat)) * mapW / (2 * math.Pi)}
}

type pt struct{ x, y float64 }

type topology struct {
	Transform struct{ Scale, Translate [2]float64 }
	Arcs      [][][2]float64
	Objects   struct {
		Countries struct {
			Geometries []struct {
				ID, Type   string
				Arcs       json.RawMessage
				Properties struct{ Name string }
			}
		}
	}
}

// areas without an ISO number in the source
var byName = map[string]string{
	"Kosovo":          "XK",
	"Somaliland":      "SO",
	"N. Cyprus":       "CY",
	"Siachen Glacier": "", // disputed: drawn, but no country
}

// parts of a country that have their own code, or belong to another one: a box
// (degrees) around the middle of the part
var parts = []struct {
	from, to                 string
	west, south, east, north float64
}{
	{"FR", "GF", -55, 1, -51, 7},
	{"FR", "GP", -62, 15.8, -60.9, 16.6},
	{"FR", "MQ", -61.3, 14.3, -60.7, 15},
	{"FR", "RE", 55, -22, 56, -20},
	{"FR", "YT", 44.8, -13.2, 45.5, -12.5},
	{"NL", "BQ", -69, 11, -62, 18},
	{"NO", "SJ", -10, 70.5, -7, 72},
	{"NO", "SJ", 9, 74, 35, 82},
	{"RU", "UA", 32.4, 44.2, 36.7, 46.3}, // Crimea
	{"Indian Ocean Ter.", "CX", 105, -11, 106, -10},
	{"Indian Ocean Ter.", "CC", 96, -13, 97.5, -11},
}

// too small for the source: a small round shape, so that there is something to
// point at and a place for the dots
var tiny = map[string][2]float64{
	"GI": {-5.35, 36.14}, "TV": {179.2, -8.52}, "TK": {-171.85, -9.2}, "UM": {166.62, 19.3}, "BV": {3.36, -54.42},
	"CX": {105.65, -10.49}, "CC": {96.87, -12.17},
}

type shape struct {
	D string  `json:"d"`
	X float64 `json:"x"` // where its dot goes: well inside its largest part
	Y float64 `json:"y"`
}

func main() {
	log.SetFlags(0)
	dir := "mapgen"
	if _, err := os.Stat(dir); err != nil {
		log.Fatal("run this in the go folder: go run ./mapgen")
	}
	geo := filepath.Join("..", "static", "geo")
	var topo topology
	var iso map[string][2]string
	read(filepath.Join(dir, "countries-50m.json"), &topo)
	read(filepath.Join(geo, "iso.json"), &iso)
	write(filepath.Join(geo, "world.json"), draw(topo, iso, 0.02, 2))
	write(filepath.Join(geo, "world-small.json"), draw(topo, iso, 0.12, 1))
}

func read(path string, v any) {
	b, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(b, v)
	}
	if err != nil {
		log.Fatalf("%s: %v", path, err)
	}
}

func write(path string, shapes map[string]shape) {
	b, err := json.Marshal(map[string]any{"w": mapW, "h": mapH, "lonLeft": lonLeft, "latTop": latTop, "shapes": shapes})
	if err == nil {
		err = os.WriteFile(path, append(b, '\n'), 0o644)
	}
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s: %d countries, %d kB\n", path, len(shapes), len(b)/1000)
}

// draw makes the shape of every country. Points closer than tol (map units) to
// the line are left out, per border line, so that neighbours keep the same one.
func draw(topo topology, iso map[string][2]string, tol float64, dec int) map[string]shape {
	arcs, ends := decode(topo, tol)
	exact, _ := decode(topo, 0)
	rings := map[string][][]int{} // country -> outlines, as lists of border lines
	for _, g := range topo.Objects.Countries.Geometries {
		if g.ID == "010" { // Antarctica
			continue
		}
		code, ok := byName[g.Properties.Name]
		if v, found := iso[g.ID]; found {
			code, ok = v[0], true
		}
		if !ok {
			code = g.Properties.Name // must be claimed by parts
		}
		var polys [][][]int
		if g.Type == "Polygon" {
			polys = make([][][]int, 1)
			check(json.Unmarshal(g.Arcs, &polys[0]))
		} else {
			check(json.Unmarshal(g.Arcs, &polys))
		}
		for _, p := range polys {
			to := code
			lon, lat := middle(topo, p[0])
			for _, m := range parts {
				if m.from == code && lon > m.west && lon < m.east && lat > m.south && lat < m.north {
					to = m.to
				}
			}
			rings[to] = append(rings[to], p...)
		}
	}
	out := map[string]shape{}
	for cc, rs := range rings {
		if len(cc) > 2 {
			log.Fatalf("%s: no country code", cc)
		}
		var lines [][]pt
		for _, from := range [][][]pt{arcs, exact} { // exact: a country too small to simplify (Monaco)
			for _, r := range merge(rs, ends) {
				if l := outline(r, from); len(l) > 3 {
					lines = append(lines, l)
				}
			}
			if len(lines) > 0 {
				break
			}
		}
		if len(lines) == 0 {
			continue
		}
		out[cc] = finish(lines, dec)
	}
	for cc, p := range tiny {
		if _, ok := out[cc]; ok {
			continue
		}
		c := project(p[0], p[1])
		var l []pt
		for i := 0; i <= 8; i++ {
			a := float64(i%8) / 8 * 2 * math.Pi
			l = append(l, pt{c.x + 0.25*math.Cos(a), c.y + 0.25*math.Sin(a)})
		}
		out[cc] = shape{D: path([][]pt{l}, 2), X: round(c.x, 2), Y: round(c.y, 2)}
	}
	for _, v := range iso {
		if _, ok := out[v[0]]; !ok && v[0] != "AQ" {
			log.Printf("no shape for %s (%s)", v[0], v[1])
		}
	}
	return out
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

// decode turns the border lines into map units, simplified; ends are their first
// and last point as in the source, to join them exactly.
func decode(topo topology, tol float64) (arcs [][]pt, ends [][2][2]int) {
	for _, a := range topo.Arcs {
		x, y := 0.0, 0.0
		l := make([]pt, 0, len(a))
		var e [2][2]int
		for i, d := range a {
			x += d[0]
			y += d[1]
			if i == 0 {
				e[0] = key(topo, x, y)
			}
			e[1] = key(topo, x, y)
			p := project(x*topo.Transform.Scale[0]+topo.Transform.Translate[0], y*topo.Transform.Scale[1]+topo.Transform.Translate[1])
			if n := len(l); n > 0 { // over the left or right edge: go on past it
				p.x += math.Round((l[n-1].x-p.x)/mapW) * mapW
			}
			l = append(l, p)
		}
		arcs = append(arcs, simplify(l, tol))
		ends = append(ends, e)
	}
	return
}

// key names a point; both sides of the date line are the same place
func key(topo topology, x, y float64) [2]int {
	if x*topo.Transform.Scale[0]+topo.Transform.Translate[0] > 179.999 {
		x = 0
	}
	return [2]int{int(x), int(y)}
}

// simplify leaves out points closer than tol to the line (Douglas-Peucker). An
// island is one closed line: it is split at its farthest point first, and a small
// one keeps enough points to stay a shape.
func simplify(l []pt, tol float64) []pt {
	if len(l) < 5 {
		return l
	}
	if l[0] == l[len(l)-1] {
		far, best := 0, 0.0
		for i, p := range l {
			if d := math.Hypot(p.x-l[0].x, p.y-l[0].y); d > best {
				far, best = i, d
			}
		}
		tol = math.Min(tol, best/6)
		return append(peucker(l[:far+1], tol), peucker(l[far:], tol)[1:]...)
	}
	return peucker(l, tol)
}

func peucker(l []pt, tol float64) []pt {
	if len(l) < 3 {
		return append([]pt{}, l...)
	}
	a, b := l[0], l[len(l)-1]
	far, best := 0, tol
	for i := 1; i < len(l)-1; i++ {
		if d := toLine(l[i], a, b); d > best {
			far, best = i, d
		}
	}
	if far == 0 {
		return []pt{a, b}
	}
	return append(peucker(l[:far+1], tol), peucker(l[far:], tol)[1:]...)
}

func toLine(p, a, b pt) float64 {
	dx, dy := b.x-a.x, b.y-a.y
	t := 0.0
	if n := dx*dx + dy*dy; n > 0 {
		t = math.Max(0, math.Min(1, ((p.x-a.x)*dx+(p.y-a.y)*dy)/n))
	}
	return math.Hypot(p.x-a.x-t*dx, p.y-a.y-t*dy)
}

// middle is the middle of an outline, in degrees
func middle(topo topology, ring []int) (lon, lat float64) {
	x0, x1, y0, y1 := 1e9, -1e9, 1e9, -1e9
	for _, i := range ring {
		x, y := 0.0, 0.0
		for _, d := range topo.Arcs[max(i, ^i)] {
			x += d[0]
			y += d[1]
			x0, x1, y0, y1 = math.Min(x0, x), math.Max(x1, x), math.Min(y0, y), math.Max(y1, y)
		}
	}
	return (x0+x1)/2*topo.Transform.Scale[0] + topo.Transform.Translate[0], (y0+y1)/2*topo.Transform.Scale[1] + topo.Transform.Translate[1]
}

// merge removes the borders between two parts of the same country (northern and
// southern Somalia) and joins what is left into closed outlines.
func merge(rings [][]int, ends [][2][2]int) [][]int {
	seen := map[int]bool{}
	for _, r := range rings {
		for _, i := range r {
			seen[i] = true
		}
	}
	var out [][]int
	next := map[[2]int][]int{} // start point -> border lines, of the outlines that change
	var open []int
	for _, r := range rings {
		inner := false
		for _, i := range r {
			inner = inner || seen[^i]
		}
		if !inner {
			out = append(out, r)
			continue
		}
		for _, i := range r {
			if !seen[^i] {
				s := start(i, ends)
				next[s] = append(next[s], i)
				open = append(open, i)
			}
		}
	}
	used := map[int]bool{}
	for _, i := range open {
		if used[i] {
			continue
		}
		var ring []int
		for !used[i] {
			used[i] = true
			ring = append(ring, i)
			for _, n := range next[start(^i, ends)] {
				if !used[n] {
					i = n
					break
				}
			}
		}
		out = append(out, ring)
	}
	return out
}

func start(i int, ends [][2][2]int) [2]int {
	if i < 0 {
		return ends[^i][1]
	}
	return ends[i][0]
}

// outline joins border lines into one closed list of points
func outline(ring []int, arcs [][]pt) []pt {
	var out []pt
	for _, i := range ring {
		a := arcs[max(i, ^i)]
		shift := 0.0
		for k := range a {
			p := a[k]
			if i < 0 {
				p = a[len(a)-1-k]
			}
			if n := len(out); n > 0 && k == 0 {
				shift = math.Round((out[n-1].x-p.x)/mapW) * mapW
				if math.Hypot(p.x+shift-out[n-1].x, p.y-out[n-1].y) < 1e-6 {
					continue // the point where the lines meet
				}
			}
			out = append(out, pt{p.x + shift, p.y})
		}
	}
	return out
}

// finish writes the path and finds the place for the dot
func finish(lines [][]pt, dec int) shape {
	var all [][]pt
	big, size := 0, 0.0
	for _, l := range lines {
		x0, x1 := 1e9, -1e9
		for _, p := range l {
			x0, x1 = math.Min(x0, p.x), math.Max(x1, p.x)
		}
		// what crosses the edge of the map is drawn on both sides; what sticks out does not show
		off := -math.Floor(x0/mapW) * mapW
		for ; x0+off < mapW; off -= mapW {
			if x1+off <= 0 {
				break
			}
			s := make([]pt, len(l))
			for i, p := range l {
				s[i] = pt{p.x + off, p.y}
			}
			if a := math.Abs(area(s)); a > size {
				big, size = len(all), a
			}
			all = append(all, s)
		}
	}
	c := deepest(all, all[big])
	if size < 2 { // a small country (Malta, Macau): rounding would change its shape
		dec = 2
	}
	return shape{D: path(all, dec), X: round(c.x, 2), Y: round(c.y, 2)}
}

func area(l []pt) (a float64) {
	for i, p := range l {
		q := l[(i+1)%len(l)]
		a += p.x*q.y - q.x*p.y
	}
	return a / 2
}

// deepest is the point of the largest part that is farthest from every border:
// the middle of a box around it can be in the sea or in another country (Norway,
// Croatia, Vietnam)
func deepest(all [][]pt, big []pt) pt {
	x0, x1, y0, y1 := 1e9, -1e9, 1e9, -1e9
	for _, p := range big {
		x0, x1, y0, y1 = math.Min(x0, p.x), math.Max(x1, p.x), math.Min(y0, p.y), math.Max(y1, p.y)
	}
	best, room := pt{(x0 + x1) / 2, (y0 + y1) / 2}, -1.0
	mid, w, h := best, x1-x0, y1-y0
	for range 5 {
		const n = 16
		c := best
		if room < 0 {
			c = mid
		}
		for i := 0; i <= n; i++ {
			for k := 0; k <= n; k++ {
				p := pt{c.x + (float64(i)/n-.5)*w, c.y + (float64(k)/n-.5)*h}
				if p.x < 0 || p.x > mapW || !inside(p, all) {
					continue
				}
				d := math.Inf(1)
				for _, l := range all {
					for j := range l {
						d = math.Min(d, toLine(p, l[j], l[(j+1)%len(l)]))
					}
				}
				if d > room {
					best, room = p, d
				}
			}
		}
		if room >= 0 {
			w, h = w/5, h/5
		} else { // nothing hit yet (a very thin country): look with a finer grid
			mid.x += w / n / 3
			mid.y += h / n / 3
		}
	}
	return best
}

func inside(p pt, all [][]pt) bool {
	in := false
	for _, l := range all {
		for i, a := range l {
			b := l[(i+1)%len(l)]
			if (a.y > p.y) != (b.y > p.y) && p.x < a.x+(p.y-a.y)/(b.y-a.y)*(b.x-a.x) {
				in = !in
			}
		}
	}
	return in
}

func round(v float64, dec int) float64 {
	f := math.Pow10(dec)
	return math.Round(v*f) / f
}

// path writes outlines as an SVG path: the first point, then the steps between the
// rounded points, which is about half the size of writing every point in full.
func path(all [][]pt, dec int) string {
	sort.SliceStable(all, func(i, k int) bool { return math.Abs(area(all[i])) > math.Abs(area(all[k])) })
	num := func(v float64) string {
		s := strconv.FormatFloat(round(v, dec), 'f', -1, 64)
		switch { // 0.5 -> .5, -0.5 -> -.5
		case s == "-0":
			return "0"
		case strings.HasPrefix(s, "0."):
			return s[1:]
		case strings.HasPrefix(s, "-0."):
			return "-" + s[2:]
		}
		return s
	}
	var b strings.Builder
	for _, l := range all {
		at := pt{round(l[0].x, dec), round(l[0].y, dec)}
		var s strings.Builder
		n := 0
		for _, p := range l[1:] {
			q := pt{round(p.x, dec), round(p.y, dec)}
			if q == at {
				continue
			}
			for _, v := range []float64{q.x - at.x, q.y - at.y} {
				t := num(v)
				if s.Len() > 0 && t[0] != '-' {
					s.WriteByte(' ')
				}
				s.WriteString(t)
			}
			at = q
			n++
		}
		if n < 3 { // an island smaller than the rounding
			continue
		}
		fmt.Fprintf(&b, "M%s %sl%sz", strconv.FormatFloat(round(l[0].x, dec), 'f', -1, 64), strconv.FormatFloat(round(l[0].y, dec), 'f', -1, 64), s.String())
	}
	if b.Len() == 0 && dec < 3 { // a country smaller than the rounding: write it finer
		return path(all, dec+1)
	}
	return b.String()
}
