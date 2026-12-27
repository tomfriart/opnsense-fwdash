package main

import (
	"encoding/json"
	"math"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Prefs are page choices kept on the server, so every browser and phone
// shows the dashboard the same way.
type Prefs struct {
	HideRulesOn *bool                  `json:"hideRulesOn,omitempty"` // firewall log leaves out the chosen rules (nil = default, on)
	HideRules   []string               `json:"hideRules,omitempty"`   // rules whose entries the firewall log hides
	Layout      map[string]*PageLayout `json:"layout,omitempty"`      // page -> where its panels are; a page not in it has the default
	MapMarks    string                 `json:"mapMarks,omitempty"`    // how blocked countries look on the map; empty = lines
	Cards       map[string]CardSets    `json:"cards,omitempty"`       // page -> card -> its own settings; a card not in it has the default ones
}

// CardSets are the settings of the cards on one page: what a card shows, its
// name, its colours. The page knows what each setting means and falls back to
// the default for a value it does not know; here they only have to be small
// and plain.
type CardSets map[string]map[string]any

// PageLayout is where the panels of one page are, on a grid of 48 columns.
type PageLayout struct {
	Cols  int        `json:"cols,omitempty"` // the columns it counts in: 48; none means 12, with rows four times as high (before December 2026)
	Items []PanelBox `json:"items"`
	Order []string   `json:"order,omitempty"` // the order in one column, on a phone; empty = as on the grid
}

type PanelBox struct {
	ID string `json:"id"`
	X  int    `json:"x"`
	Y  int    `json:"y"`
	W  int    `json:"w"`
	H  int    `json:"h"`
}

const maxPages, maxPanels = 12, 60

// cardID: the name of a card, and a number when the page has it more than once:
// speed, speed-2, speed-3.
func cardID(s string) bool {
	name, n, more := strings.Cut(s, "-")
	return plainID(name) && (!more || len(n) > 0 && len(n) <= 2 && n[0] != '0' && strings.Trim(n, "0123456789") == "")
}

func plainText(v any) bool {
	s, ok := v.(string)
	return ok && utf8.RuneCountInString(s) <= 80 && strings.IndexFunc(s, unicode.IsControl) < 0
}

// okSettings: up to 24 settings, each a short text, a number, yes or no, or a list of short texts.
func okSettings(set map[string]any) bool {
	for k, v := range set {
		if !plainID(k) {
			return false
		}
		switch v := v.(type) {
		case bool:
		case float64:
			if math.Abs(v) > 1e9 {
				return false
			}
		case []any:
			if len(v) > 24 {
				return false
			}
			for _, x := range v {
				if !plainText(x) {
					return false
				}
			}
		default:
			if !plainText(v) {
				return false
			}
		}
	}
	return len(set) <= 24
}

// plainID: only small letters, so a stored name can never be anything else on the page.
func plainID(s string) bool {
	for _, c := range s {
		if c < 'a' || c > 'z' {
			return false
		}
	}
	return s != "" && len(s) <= 24
}

func (l *PageLayout) ok() bool {
	cols, fine := 12, 1
	if l.Cols == 48 {
		cols, fine = 48, 4
	} else if l.Cols != 0 && l.Cols != 12 {
		return false
	}
	if len(l.Items) > maxPanels || len(l.Order) > maxPanels {
		return false
	}
	seen := map[string]bool{}
	for _, b := range l.Items {
		if !cardID(b.ID) || seen[b.ID] || b.X < 0 || b.Y < 0 || b.W < 1 || b.H < 1 || b.X+b.W > cols || b.Y > 2000*fine || b.H > 100*fine {
			return false
		}
		seen[b.ID] = true
	}
	for _, id := range l.Order {
		if !cardID(id) {
			return false
		}
	}
	return true
}

// handlePrefs (POST) updates the keys present in the body and keeps the
// others; an empty hideRules list clears it, a page set to null in layout gets
// its default layout back, and a card set to null in cards its default settings.
func (a *App) handlePrefs(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var in Prefs
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || len(in.HideRules) > 200 {
		jsonErr(w, 400, "bad request")
		return
	}
	for _, s := range in.HideRules {
		if s == "" || len(s) > 200 {
			jsonErr(w, 400, "bad rule name")
			return
		}
	}
	switch in.MapMarks {
	case "", "lines", "fine", "wide", "light", "dots": // as in static/js/map.js
	default:
		jsonErr(w, 400, "bad map marks")
		return
	}
	for page, l := range in.Layout {
		if !plainID(page) || l != nil && !l.ok() {
			jsonErr(w, 400, "bad layout")
			return
		}
	}
	for page, cards := range in.Cards {
		for id, set := range cards {
			if !plainID(page) || !cardID(id) || !okSettings(set) {
				jsonErr(w, 400, "bad card settings")
				return
			}
		}
	}
	a.mu.Lock()
	p := a.more.Prefs
	if in.HideRulesOn != nil {
		p.HideRulesOn = in.HideRulesOn
	}
	if in.HideRules != nil { // decoded [] is non-nil: clears
		p.HideRules = in.HideRules
	}
	if in.MapMarks != "" {
		p.MapMarks = in.MapMarks
	}
	if in.Layout != nil {
		all := map[string]*PageLayout{} // a new map: the old one may be on its way to a browser
		for page, l := range p.Layout {
			all[page] = l
		}
		for page, l := range in.Layout {
			if l == nil {
				delete(all, page)
				continue
			}
			if l.Items == nil {
				l.Items = []PanelBox{}
			}
			all[page] = l
		}
		if len(all) > maxPages {
			a.mu.Unlock()
			jsonErr(w, 400, "too many pages")
			return
		}
		p.Layout = all
	}
	if in.Cards != nil {
		all := map[string]CardSets{}
		for page, cards := range p.Cards {
			all[page] = cards
		}
		for page, cards := range in.Cards {
			now := CardSets{}
			for id, set := range all[page] {
				now[id] = set
			}
			for id, set := range cards {
				if delete(now, id); len(set) > 0 {
					now[id] = set
				}
			}
			if delete(all, page); len(now) > 0 {
				all[page] = now
			}
			if len(now) > maxPanels || len(all) > maxPages {
				a.mu.Unlock()
				jsonErr(w, 400, "too many cards")
				return
			}
		}
		p.Cards = all
	}
	a.more.Prefs = p
	b, _ := json.Marshal(p)
	a.mu.Unlock()
	if err := a.st.SetSetting("prefs", string(b)); err != nil {
		jsonErr(w, 500, "could not save")
		return
	}
	a.sendMore("prefs")
	w.Header().Set("Content-Type", "application/json")
	w.Write(b)
}
