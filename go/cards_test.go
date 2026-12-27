package main

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

// The settings of a card are kept on the server, per page and card, apart from
// the layout: saving one card leaves the others alone.
func TestCardSettingsStoredPerCard(t *testing.T) {
	a, _ := newTestApp(t)
	for _, b := range []string{
		`{"layout":{"overview":{"cols":48,"items":[{"id":"speed","x":0,"y":0,"w":16,"h":16},{"id":"speed-2","x":16,"y":0,"w":16,"h":16}],"order":["speed-2","speed"]}}}`,
		`{"cards":{"overview":{"speed":{"name":"Internet <b>","size":"l","net":"WAN","show":["down","up"]},"speed-2":{"net":"lan","peak":90.5,"low":true}}}}`,
		`{"cards":{"overview":{"speed-2":{"net":"dmz"}},"traffic":{"clients":{"dir":"up"}}}}`,
	} {
		if c := postPrefs(a, b); c != 200 {
			t.Fatalf("%s: %d", b, c)
		}
	}
	a.more.Prefs = Prefs{}
	a.loadMore()
	c := a.more.Prefs.Cards
	if s := c["overview"]["speed"]; s["name"] != "Internet <b>" || s["size"] != "l" || len(s["show"].([]any)) != 2 {
		t.Errorf("the first card changed: %v", s)
	}
	if s := c["overview"]["speed-2"]; len(s) != 1 || s["net"] != "dmz" {
		t.Errorf("the second card is not what was saved last: %v", s)
	}
	if c["traffic"]["clients"]["dir"] != "up" || a.more.Prefs.Layout["overview"].Items[1].ID != "speed-2" || a.more.Prefs.Layout["overview"].Order[0] != "speed-2" {
		t.Errorf("after reload %+v %+v", c, a.more.Prefs.Layout["overview"])
	}
	// null forgets the settings of one card, and an empty page leaves nothing behind
	if postPrefs(a, `{"cards":{"overview":{"speed":null},"traffic":{"clients":null}}}`) != 200 {
		t.Fatal("reset")
	}
	if c := a.more.Prefs.Cards; len(c) != 1 || len(c["overview"]) != 1 {
		t.Errorf("after reset %+v", c)
	}
}

func TestCardSettingsRefused(t *testing.T) {
	a, _ := newTestApp(t)
	card := func(s string) string { return `{"cards":{"overview":{"speed":` + s + `}}}` }
	keys := make([]string, 25)
	for i := range keys {
		keys[i] = fmt.Sprintf(`"k%c":1`, 'a'+i)
	}
	for name, body := range map[string]string{
		"page with markup":   `{"cards":{"<b>":{"speed":{}}}}`,
		"card with markup":   `{"cards":{"overview":{"<b>":{}}}}`,
		"card number 0":      `{"cards":{"overview":{"speed-0":{}}}}`,
		"card number 100":    `{"cards":{"overview":{"speed-100":{}}}}`,
		"card without name":  `{"cards":{"overview":{"-2":{}}}}`,
		"setting with a dot": card(`{"a.b":1}`),
		"object inside":      card(`{"a":{"b":1}}`),
		"list of numbers":    card(`{"a":[1]}`),
		"null inside":        card(`{"a":null}`),
		"long text":          card(`{"name":"` + strings.Repeat("x", 81) + `"}`),
		"line break":         card(`{"name":"a\nb"}`),
		"huge number":        card(`{"cpu":1e300}`),
		"long list":          card(`{"cols":["` + strings.Repeat(`a","`, 30) + `a"]}`),
		"too many settings":  card(`{` + strings.Join(keys, ",") + `}`),
	} {
		if c := postPrefs(a, body); c != 400 {
			t.Errorf("%s: %d, want 400", name, c)
		}
	}
	if len(a.more.Prefs.Cards) != 0 {
		t.Errorf("something was stored: %+v", a.more.Prefs.Cards)
	}
	// cards nobody has cannot fill the database
	for i := 0; i < 200; i++ {
		postPrefs(a, fmt.Sprintf(`{"cards":{"overview":{"p%c%c":{"a":1}}}}`, 'a'+i/26, 'a'+i%26))
	}
	if n := len(a.more.Prefs.Cards["overview"]); n > maxPanels || n < maxPanels-1 {
		t.Errorf("%d cards stored", n)
	}
	for i := 0; i < 30; i++ {
		postPrefs(a, fmt.Sprintf(`{"cards":{"page%c%c":{"speed":{"a":1}}}}`, 'a'+i/26, 'a'+i%26))
	}
	if n := len(a.more.Prefs.Cards); n > maxPages {
		t.Errorf("%d pages stored", n)
	}
}

// every setting the page offers (opts in its panels) has a name and values the server keeps
func TestCardSettingsOfThePageAreAccepted(t *testing.T) {
	name, value := regexp.MustCompile(`\bk: '([^']*)'|\blimit\('([^']*)'|\bo\.put\('([^']*)'`), regexp.MustCompile(`\bof: (\[\[.*?\]\])`)
	word := regexp.MustCompile(`\['([^']*)', ?'`)
	n := 0
	for _, f := range []string{"cards.js", "panels-traffic.js", "panels-security.js"} {
		b, err := os.ReadFile("../static/js/" + f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range name.FindAllStringSubmatch(string(b), -1) {
			n++
			if k := m[1] + m[2] + m[3]; !okSettings(map[string]any{k: true}) {
				t.Errorf("%s: the server refuses the setting %q", f, k)
			}
		}
		for _, m := range value.FindAllStringSubmatch(string(b), -1) {
			var all []any
			for _, w := range word.FindAllStringSubmatch(m[1], -1) {
				all = append(all, w[1])
			}
			if len(all) > 0 && !okSettings(map[string]any{"show": all}) {
				t.Errorf("%s: the server refuses the values %v", f, all)
			}
		}
	}
	if n < 30 {
		t.Fatalf("found only %d settings on the page", n)
	}
}
