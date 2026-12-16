package main

import (
	"encoding/json"
	"net/http"
)

// Prefs are page choices kept on the server, so every browser and phone
// shows the dashboard the same way.
type Prefs struct {
	HideRulesOn *bool    `json:"hideRulesOn,omitempty"` // firewall log leaves out the chosen rules (nil = default, on)
	HideRules   []string `json:"hideRules,omitempty"`   // rules whose entries the firewall log hides
}

// handlePrefs (POST) updates the keys present in the body and keeps the
// others; an empty hideRules list clears it.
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
	a.mu.Lock()
	p := a.more.Prefs
	if in.HideRulesOn != nil {
		p.HideRulesOn = in.HideRulesOn
	}
	if in.HideRules != nil { // decoded [] is non-nil: clears
		p.HideRules = in.HideRules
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
