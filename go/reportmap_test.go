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
	m := mapOf(panelJSON(t, h, "/api/panel?id=map&range=24h"))
	if m == nil {
		t.Fatal("no map")
	}
	if m.SVG != "" {
		t.Fatal("the page draws the map itself, no SVG needed")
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
	west, north := lonLatXY(55, 5.9) // the corners around Germany
	east, south := lonLatXY(47.3, 15)
	if de == nil || de.N == 0 || de.X < west || de.X > east || de.Y < north || de.Y > south {
		t.Fatalf("Germany's block dot should be in Europe with a count: %+v", de)
	}
	if cn == nil || cn.N != 12 || cn.X < 700 || cn.Sev != "High" || cn.By["Low"] != 4 || cn.By["Med"] != 4 {
		t.Fatalf("China: 12 threats, 4 of each level, the worst high, got %+v", cn)
	}
	cnAt := func(tsev string) (n int64, sev string) {
		for _, d := range mapOf(panelJSON(t, h, "/api/panel?id=map&range=24h&tsev="+tsev)).Dots {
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
	html := getURL(t, h, "/api/report?panels=map&range=24h&format=html&dots=1&threats=0").Body.String()
	if !strings.Contains(html, `fill="#f43f5e" fill-opacity=".85"`) || strings.Contains(html, `class="thr"`) {
		t.Fatal("report with dots on and threats off: red dots only")
	}
	html = getURL(t, h, "/api/report?panels=map&range=24h&format=html&dots=0").Body.String()
	if strings.Contains(html, `fill="#f43f5e" fill-opacity=".85"`) || !strings.Contains(html, `class="thr"`) || !strings.Contains(html, `class="thr-c"`) {
		t.Fatal("report with dots off: threat signs and outlines only")
	}
	if !strings.Contains(html, SevColor("High")) || !strings.Contains(html, "4 high, 4 medium, 4 low") {
		t.Fatal("the sign has the worst level's colour and the split in its tooltip")
	}
}
