package main

import (
	"regexp"
	"strings"
	"testing"
)

// The full views and reports use the words of the page: blocked and allowed, devices,
// and the names OPNsense itself uses: rules, states, gateways, GeoIP.
func TestReportsUseThePagesWords(t *testing.T) {
	_, h := seedReportData(t)
	old := regexp.MustCompile(`\b(Blocks|Passes|Passed|Clients?|clients?|allow-list|block-list|Polic(y|ies)|polic(y|ies)|[Ss]essions?|[Gg]eography|FortiGate|FortiOS|SD-WAN|Virtual IPs?|virtual IPs?|VDOM)\b`)
	for _, p := range panelOrder {
		r := panelJSON(t, h, "/api/panel?id="+p.ID+"&range=24h")
		words := append([]string{p.Title}, r.Notes...)
		for _, s := range r.Stats {
			words = append(words, s.Label, s.Sub)
		}
		for _, f := range r.Filters {
			words = append(words, f.Label)
			if f.Key != "hide" { // the names of your own rules
				for _, o := range f.Options {
					words = append(words, o[1])
				}
			}
		}
		for _, s := range r.Sections {
			words = append(words, s.Title, s.Note)
			if s.Table != nil {
				words = append(words, s.Table.Empty)
				for _, c := range s.Table.Cols {
					words = append(words, c.Name, c.Sub)
				}
			}
			if s.Chart != nil {
				for _, x := range s.Chart.Series {
					if p.ID != "rules" && p.ID != "map" { // names of rules and countries
						words = append(words, x.Name)
					}
				}
			}
		}
		for _, w := range words {
			if old.MatchString(w) {
				t.Errorf("%s: %q", p.ID, strings.TrimSpace(w))
			}
		}
	}
}
