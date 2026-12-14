package main

import (
	"strings"
	"testing"
)

func mapOf(r Report) *GeoMap {
	for _, s := range r.Sections {
		if s.Map != nil {
			return s.Map
		}
	}
	return nil
}

// The map shows red dots for blocks and warning signs for threats, each at
// the country's centre; both can be switched off, and the threat level picked.
func TestMapDotsForBlocksAndThreats(t *testing.T) {
	_, h := seedReportData(t)
	m := mapOf(panelJSON(t, h, "/api/panel?id=map&range=24h&nomap=1"))
	if m == nil {
		t.Fatal("no map")
	}
	if m.SVG != "" {
		t.Fatal("nomap=1: the view draws the map itself, no SVG needed")
	}
	var de, cn *MapDot
	for i, d := range m.Dots {
		if d.K == "b" && d.CC == "DE" && !d.Loc {
			de = &m.Dots[i]
		}
		if d.K == "t" && d.CC == "CN" && !d.Loc {
			cn = &m.Dots[i]
		}
	}
	if de == nil || de.N == 0 || de.X < 450 || de.X > 600 || de.Y < 50 || de.Y > 150 {
		t.Fatalf("Germany's block dot should be in Europe with a count: %+v", de)
	}
	if cn == nil || cn.N != 12 || cn.X < 700 || cn.Sev != "High" || cn.By["Low"] != 4 || cn.By["Med"] != 4 {
		t.Fatalf("China: 12 threats, 4 of each level, the worst high, got %+v", cn)
	}
	cnAt := func(tsev string) (n int64, sev string) {
		for _, d := range mapOf(panelJSON(t, h, "/api/panel?id=map&range=24h&nomap=1&tsev="+tsev)).Dots {
			if d.K == "t" && d.CC == "CN" && !d.Loc {
				return d.N, d.Sev
			}
		}
		return 0, ""
	}
	if n, sev := cnAt("med"); n != 8 || sev != "High" {
		t.Fatalf("medium and high: 8, got %d %s", n, sev)
	}
	if n, _ := cnAt("high"); n != 4 {
		t.Fatalf("high only: 4, got %d", n)
	}
	// a report draws what is switched on
	html := get(t, h, "/api/report?panels=map&range=24h&format=html&dots=1&threats=0").Body.String()
	if !strings.Contains(html, `fill="#f43f5e" fill-opacity=".85"`) || strings.Contains(html, `class="thr"`) {
		t.Fatal("report with dots on and threats off: red dots only")
	}
	html = get(t, h, "/api/report?panels=map&range=24h&format=html&dots=0").Body.String()
	if strings.Contains(html, `fill="#f43f5e" fill-opacity=".85"`) || !strings.Contains(html, `class="thr"`) || !strings.Contains(html, `class="thr-c"`) {
		t.Fatal("report with dots off: threat signs and outlines only")
	}
	if !strings.Contains(html, SevColor("High")) || !strings.Contains(html, "4 high, 4 medium, 4 low") {
		t.Fatal("the sign has the worst level's colour and the split in its tooltip")
	}
}

// Australia comes as several shapes: they must become one, centred on the
// mainland, so its hatch and dot are where the country is.
func TestMergeShapesOnePerCountry(t *testing.T) {
	got := mergeShapes([]countryShape{
		{cc: "AU", name: "Australia", d: "M1,1Z", cx: 800, cy: 400, area: 5000},
		{cc: "BE", d: "M2,2Z", cx: 1, cy: 1, area: 1},
		{cc: "AU", name: "Ashmore and Cartier Is.", d: "M3,3Z", cx: 700, cy: 350, area: 2},
	})
	if len(got) != 2 || got[0].cc != "AU" {
		t.Fatalf("got %+v", got)
	}
	au := got[0]
	if au.d != "M1,1ZM3,3Z" || au.cx != 800 || au.cy != 400 || au.name != "Australia" {
		t.Errorf("AU = %+v", au)
	}
}
