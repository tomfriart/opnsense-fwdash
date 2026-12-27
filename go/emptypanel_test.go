package main

import (
	"net/http"
	"regexp"
	"testing"
)

// A new installation, or a range without data: every list a panel sends must be
// [], not null. The full view stopped drawing at the first null ("Loading…").
func TestEmptyPanelsSendEmptyLists(t *testing.T) {
	a := testApp(t)
	h := a.Routes(http.NotFoundHandler())
	null := regexp.MustCompile(`"\w+":null`)
	for _, p := range panelOrder {
		for _, rg := range []string{"1h", "24h", "30d"} {
			rec := getURL(t, h, "/api/panel?id="+p.ID+"&range="+rg)
			if rec.Code != 200 {
				t.Errorf("%s %s: HTTP %d %s", p.ID, rg, rec.Code, rec.Body.String())
			} else if n := null.FindAllString(rec.Body.String(), -1); n != nil {
				t.Errorf("%s %s: %v", p.ID, rg, n)
			}
		}
	}
}
