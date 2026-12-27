package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// page preferences are kept on the server so every browser sees the same
func TestPrefsStoredAndValidated(t *testing.T) {
	a, _ := newTestApp(t)
	post := func(body string) int {
		rec := httptest.NewRecorder()
		a.handlePrefs(rec, httptest.NewRequest("POST", "/api/prefs", strings.NewReader(body)))
		return rec.Code
	}
	if c := post(`{"hideRulesOn":false,"hideRules":["rdr rule","block bots"]}`); c != 200 {
		t.Fatalf("save: %d", c)
	}
	if c := post(`{"other":1}`); c != 400 {
		t.Fatalf("unknown key accepted: %d", c)
	}
	if c := post(`{"hideRules":["` + strings.Repeat("x", 300) + `"]}`); c != 400 {
		t.Fatalf("long rule accepted: %d", c)
	}
	a.loadMore()
	p := a.more.Prefs
	if p.HideRulesOn == nil || *p.HideRulesOn || len(p.HideRules) != 2 || p.HideRules[1] != "block bots" {
		t.Fatalf("after reload %+v", p)
	}
	// a partial update keeps the other key
	post(`{"hideRulesOn":true}`)
	if p := a.more.Prefs; !*p.HideRulesOn || len(p.HideRules) != 2 {
		t.Fatalf("partial update %+v", p)
	}
}

// How blocked countries look on the map is chosen in the settings: only the
// known marks are taken, and the other choices stay as they are.
func TestMapMarksAreKept(t *testing.T) {
	a, _ := newTestApp(t)
	post := func(body string) int {
		rec := httptest.NewRecorder()
		a.handlePrefs(rec, httptest.NewRequest("POST", "/api/prefs", strings.NewReader(body)))
		return rec.Code
	}
	post(`{"hideRules":["block bots"]}`)
	for _, m := range []string{"fine", "wide", "light", "dots", "lines"} {
		if c := post(`{"mapMarks":"` + m + `"}`); c != 200 || a.more.Prefs.MapMarks != m {
			t.Fatalf("%s: %d, kept %q", m, c, a.more.Prefs.MapMarks)
		}
	}
	post(`{"mapMarks":"dots"}`)
	for _, bad := range []string{`{"mapMarks":"zebra"}`, `{"mapMarks":7}`} {
		if c := post(bad); c != 400 {
			t.Fatalf("%s accepted: %d", bad, c)
		}
	}
	post(`{"hideRulesOn":true}`)
	a.more.Prefs = Prefs{}
	a.loadMore()
	if p := a.more.Prefs; p.MapMarks != "dots" || len(p.HideRules) != 1 {
		t.Fatalf("after a restart %+v", p)
	}
}
