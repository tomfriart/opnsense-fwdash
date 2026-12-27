package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

func postPrefs(a *App, body string) int {
	rec := httptest.NewRecorder()
	a.handlePrefs(rec, httptest.NewRequest("POST", "/api/prefs", strings.NewReader(body)))
	return rec.Code
}

// the layout of a page is kept on the server, per page
func TestLayoutStoredPerPage(t *testing.T) {
	a, _ := newTestApp(t)
	if c := postPrefs(a, `{"hideRules":["block bots"]}`); c != 200 {
		t.Fatal(c)
	}
	if c := postPrefs(a, `{"layout":{"overview":{"items":[{"id":"speed","x":0,"y":0,"w":4,"h":4},{"id":"map","x":4,"y":0,"w":8,"h":8}],"order":["map","speed"]}}}`); c != 200 {
		t.Fatalf("save: %d", c)
	}
	if c := postPrefs(a, `{"layout":{"traffic":{"items":[{"id":"clients","x":0,"y":0,"w":12,"h":6}]}}}`); c != 200 {
		t.Fatalf("second page: %d", c)
	}
	a.more.Prefs = Prefs{}
	a.loadMore()
	p := a.more.Prefs
	if len(p.Layout) != 2 || len(p.Layout["overview"].Items) != 2 || p.Layout["overview"].Order[0] != "map" || p.Layout["traffic"].Items[0].W != 12 {
		t.Fatalf("after reload %+v", p.Layout)
	}
	if len(p.HideRules) != 1 {
		t.Fatal("saving a layout lost the hidden rules")
	}
	// null puts one page back to the default and leaves the other
	if c := postPrefs(a, `{"layout":{"overview":null}}`); c != 200 {
		t.Fatalf("reset: %d", c)
	}
	if l := a.more.Prefs.Layout; len(l) != 1 || l["traffic"] == nil {
		t.Fatalf("after reset %+v", l)
	}
}

func TestLayoutRefused(t *testing.T) {
	a, _ := newTestApp(t)
	item := func(s string) string { return `{"layout":{"overview":{"items":[` + s + `]}}}` }
	many := make([]string, 61)
	for i := range many {
		many[i] = fmt.Sprintf(`{"id":"p%c%c","x":0,"y":%d,"w":4,"h":4}`, 'a'+i/26, 'a'+i%26, i)
	}
	for name, body := range map[string]string{
		"outside the 12 columns": item(`{"id":"map","x":8,"y":0,"w":8,"h":4}`),
		"negative place":         item(`{"id":"map","x":-1,"y":0,"w":4,"h":4}`),
		"no width":               item(`{"id":"map","x":0,"y":0,"w":0,"h":4}`),
		"far too high":           item(`{"id":"map","x":0,"y":0,"w":4,"h":4000}`),
		"far too low":            item(`{"id":"map","x":0,"y":99999,"w":4,"h":4}`),
		"name with markup":       item(`{"id":"<img src=x>","x":0,"y":0,"w":4,"h":4}`),
		"same panel twice":       item(`{"id":"map","x":0,"y":0,"w":4,"h":4},{"id":"map","x":4,"y":0,"w":4,"h":4}`),
		"unknown key":            item(`{"id":"map","x":0,"y":0,"w":4,"h":4,"html":"x"}`),
		"too many panels":        item(strings.Join(many, ",")),
		"page name with markup":  `{"layout":{"<b>":{"items":[]}}}`,
		"order with markup":      `{"layout":{"overview":{"items":[],"order":["<b>"]}}}`,
	} {
		if c := postPrefs(a, body); c != 400 {
			t.Errorf("%s: %d, want 400", name, c)
		}
	}
	for i := 0; i < 30; i++ { // page names nobody asked for cannot fill the database
		postPrefs(a, fmt.Sprintf(`{"layout":{"page%c%c":{"items":[]}}}`, 'a'+i/26, 'a'+i%26))
	}
	if n := len(a.more.Prefs.Layout); n > 12 {
		t.Errorf("%d pages stored", n)
	}
}

// The page has 48 columns now. A layout says how many it counts in; one from
// before that says nothing and still means 12.
func TestLayoutOf48Columns(t *testing.T) {
	a, _ := newTestApp(t)
	if c := postPrefs(a, `{"layout":{"overview":{"cols":48,"items":[{"id":"speed","x":0,"y":0,"w":17,"h":15},{"id":"map","x":17,"y":7000,"w":31,"h":240}]},"traffic":{"items":[{"id":"clients","x":0,"y":0,"w":12,"h":6}]}}}`); c != 200 {
		t.Fatalf("save: %d", c)
	}
	a.more.Prefs = Prefs{}
	a.loadMore()
	l := a.more.Prefs.Layout
	if l["overview"] == nil || l["overview"].Cols != 48 || l["overview"].Items[1].W != 31 || l["traffic"].Cols != 0 {
		t.Fatalf("after reload %+v %+v", l["overview"], l["traffic"])
	}
	if b, _ := json.Marshal(l["overview"]); !strings.Contains(string(b), `"cols":48`) {
		t.Fatalf("the page cannot see in how many columns it counts: %s", b)
	}
	for name, body := range map[string]string{
		"outside the 48 columns":  `{"cols":48,"items":[{"id":"map","x":20,"y":0,"w":29,"h":4}]}`,
		"far too high":            `{"cols":48,"items":[{"id":"map","x":0,"y":0,"w":29,"h":401}]}`,
		"far too low":             `{"cols":48,"items":[{"id":"map","x":0,"y":8001,"w":29,"h":4}]}`,
		"a number of columns":     `{"cols":7,"items":[]}`,
		"no columns":              `{"cols":-12,"items":[]}`,
		"48 wide, counting in 12": `{"items":[{"id":"map","x":0,"y":0,"w":48,"h":4}]}`,
	} {
		if c := postPrefs(a, `{"layout":{"overview":`+body+`}}`); c != 400 {
			t.Errorf("%s: %d, want 400", name, c)
		}
	}
}

// A map in the snapshot must never be changed in place: it is encoded elsewhere.
func TestLayoutIsReplacedNotChanged(t *testing.T) {
	a, _ := newTestApp(t)
	postPrefs(a, `{"layout":{"overview":{"items":[]}}}`)
	before := a.more.Prefs
	postPrefs(a, `{"layout":{"traffic":{"items":[]}}}`)
	if len(before.Layout) != 1 {
		t.Fatal("an earlier copy of the preferences changed")
	}
	b, _ := json.Marshal(a.more.Prefs)
	if !strings.Contains(string(b), `"items":[]`) {
		t.Fatalf("an empty page must stay an empty list: %s", b)
	}
}
