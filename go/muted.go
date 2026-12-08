package main

// Muted Suricata signatures: still stored, but not shown, counted or notified.

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
)

func (a *App) loadMuted() {
	m := map[int]string{}
	if v := a.st.Setting("muted"); v != "" {
		json.Unmarshal([]byte(v), &m)
	}
	a.mu.Lock()
	a.muted = m
	a.mu.Unlock()
}

func (a *App) isMuted(sid int) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	_, ok := a.muted[sid]
	return ok
}

func (a *App) SetMuted(sid int, sig string, mute bool) error {
	a.mu.Lock()
	if mute {
		a.muted[sid] = sig
	} else {
		delete(a.muted, sid)
	}
	b, _ := json.Marshal(a.muted)
	m := map[int]string{}
	for k, v := range a.muted {
		m[k] = v
	}
	a.mu.Unlock()
	go a.recountThreats(context.Background())
	a.hub.Send("muted", m)
	return a.st.SetSetting("muted", string(b))
}

func (a *App) mutedSQL() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if len(a.muted) == 0 {
		return ""
	}
	ids := make([]string, 0, len(a.muted))
	for sid := range a.muted {
		ids = append(ids, strconv.Itoa(sid))
	}
	return " AND sid NOT IN (" + strings.Join(ids, ",") + ")"
}

func (a *App) handleMute(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		SID  int    `json:"sid"`
		Sig  string `json:"sig"`
		Mute bool   `json:"mute"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || req.SID <= 0 {
		jsonErr(w, 400, "bad request")
		return
	}
	if len(req.Sig) > 300 {
		req.Sig = req.Sig[:300]
	}
	if err := a.SetMuted(req.SID, req.Sig, req.Mute); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
