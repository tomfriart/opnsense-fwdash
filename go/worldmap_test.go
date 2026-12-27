package main

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
)

type testShape struct {
	D    string
	X, Y float64
}

var pathPart = regexp.MustCompile(`([Ml])([^Mlz]*)`)
var pathNum = regexp.MustCompile(`-?(\d+\.?\d*|\.\d+)`)

// outlines turns a path of the map files back into closed lists of points.
func outlines(t *testing.T, cc, d string) (out [][][2]float64) {
	t.Helper()
	for _, m := range pathPart.FindAllStringSubmatch(d, -1) {
		var n []float64
		for _, s := range pathNum.FindAllString(m[2], -1) {
			f, _ := strconv.ParseFloat(s, 64)
			n = append(n, f)
		}
		if len(n)%2 != 0 || len(n) == 0 {
			t.Fatalf("%s: %d numbers in %.40q", cc, len(n), m[0])
		}
		if m[1] == "M" {
			out = append(out, [][2]float64{{n[0], n[1]}})
			continue
		}
		l := &out[len(out)-1]
		for i := 0; i < len(n); i += 2 {
			p := (*l)[len(*l)-1]
			*l = append(*l, [2]float64{p[0] + n[i], p[1] + n[i+1]})
		}
	}
	return out
}

func covers(all [][][2]float64, x, y float64) bool {
	in := false
	for _, l := range all {
		for i, a := range l {
			b := l[(i+1)%len(l)]
			if (a[1] > y) != (b[1] > y) && x < a[0]+(y-a[1])/(b[1]-a[1])*(b[0]-a[0]) {
				in = !in
			}
		}
	}
	return in
}

// Both map files (the page's and the reports'): every outline is closed without a
// line across the map, every country has a shape with its dot inside it, and known
// places lie in the right country.
func TestWorldMap(t *testing.T) {
	root := env("STATIC_DIR", "/static")
	var iso map[string][2]string
	b, err := os.ReadFile(filepath.Join(root, "geo", "iso.json"))
	if err != nil || json.Unmarshal(b, &iso) != nil {
		t.Fatal("iso.json: ", err)
	}
	for file, most := range map[string]int{"world.json": 800_000, "world-small.json": 300_000} {
		var w struct {
			W, H   float64
			Shapes map[string]testShape
		}
		b, err := os.ReadFile(filepath.Join(root, "geo", file))
		if err != nil || json.Unmarshal(b, &w) != nil {
			t.Fatal(file, err)
		}
		if w.W != mapW || w.H != mapH {
			t.Errorf("%s: %v x %v, the code expects %d x %d", file, w.W, w.H, mapW, mapH)
		}
		if len(b) > most {
			t.Errorf("%s: %d bytes", file, len(b))
		}
		lines := map[string][][][2]float64{}
		for cc, s := range w.Shapes {
			o := outlines(t, cc, s.D)
			lines[cc] = o
			for _, l := range o {
				for i, p := range l {
					q := l[(i+1)%len(l)]                       // the last one closes the outline
					if math.Hypot(p[0]-q[0], p[1]-q[1]) > 80 { // the longest real one is 77: the US-Canada border
						t.Errorf("%s %s: a line from %v to %v", file, cc, p, q)
					}
				}
			}
			if !covers(o, s.X, s.Y) {
				t.Errorf("%s %s: its dot at %v, %v is outside the country", file, cc, s.X, s.Y)
			}
		}
		for _, v := range iso {
			if _, ok := lines[v[0]]; !ok && v[0] != "AQ" {
				t.Errorf("%s: no shape for %s", file, v[1])
			}
		}
		for _, p := range []struct {
			cc, name string
			lat, lon float64
		}{
			{"BE", "Brussels", 50.85, 4.35}, {"US", "Denver", 39.74, -104.99}, {"AU", "Alice Springs", -23.7, 133.88}, {"NZ", "Taupo", -38.7, 176.2},
			{"RU", "Moscow", 55.75, 37.62}, {"RU", "Kamchatka", 56, 160}, {"RU", "Chukotka, west of the date line", 66.5, -175}, {"RU", "Chukotka, east of it", 67, 176},
			{"FJ", "Fiji", -17.8, 178}, {"XK", "Pristina", 42.66, 21.16}, {"SO", "Hargeisa", 9.56, 44.06}, {"SO", "Mogadishu", 2.2, 45.2},
			{"CY", "north of Nicosia", 35.27, 33.4}, {"CY", "Limassol", 34.8, 33}, {"UA", "Simferopol", 45.1, 34.1}, {"UA", "Kyiv", 50.45, 30.52},
			{"FR", "Paris", 48.85, 2.35}, {"GF", "French Guiana", 4, -53}, {"RE", "Réunion", -21.1, 55.5}, {"SJ", "Svalbard", 78.8, 16}, {"NO", "Oslo", 60.2, 10.7},
			{"SG", "Singapore", 1.36, 103.82}, {"MT", "Malta", 35.88, 14.45},
		} {
			x, y := lonLatXY(p.lat, p.lon)
			for cc, o := range lines {
				if in := covers(o, x, y); in != (cc == p.cc) {
					t.Errorf("%s: %s in %q: %v", file, p.name, cc, in)
				}
			}
		}
	}
}
