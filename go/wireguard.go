package main

// WireGuard peers, and the peers that should not raise an offline alert.

import (
	"context"
	"encoding/json"
	"net/http"
)

func (a *App) pollWG(ctx context.Context) error {
	var raw json.RawMessage
	if err := a.opn.Get(ctx, "/api/wireguard/service/show", &raw); err != nil {
		return err
	}
	peers, err := ParseWG(raw)
	if err != nil {
		return err
	}
	a.mu.Lock()
	old := a.wg
	a.wg = peers
	a.mu.Unlock()
	a.hub.Send("wg", peers)
	a.checkWG(old, peers)
	return nil
}

// ---------- WireGuard: peers without an offline alert ----------

// wgQuiet reports whether the offline alert is switched off for this peer.
func (a *App) wgQuiet(tunnel, name string) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.more.WgQuiet[tunnel+"/"+name]
}

func (a *App) handleWgQuiet(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		Tunnel string `json:"tunnel"`
		Name   string `json:"name"`
		Quiet  bool   `json:"quiet"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || req.Name == "" || len(req.Tunnel)+len(req.Name) > 200 {
		jsonErr(w, 400, "bad request")
		return
	}
	known := false
	a.mu.Lock()
	for _, p := range a.wg {
		if p.Tunnel == req.Tunnel && p.Name == req.Name {
			known = true
		}
	}
	key := req.Tunnel + "/" + req.Name
	if known || !req.Quiet { // switching back on also works for a peer that was removed
		if req.Quiet {
			a.more.WgQuiet[key] = true
		} else {
			delete(a.more.WgQuiet, key)
		}
	}
	b, _ := json.Marshal(a.more.WgQuiet)
	a.mu.Unlock()
	if !known && req.Quiet {
		jsonErr(w, 404, "unknown WireGuard peer")
		return
	}
	if err := a.st.SetSetting("wgQuiet", string(b)); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	a.sendMore("wgQuiet")
	writeJSON(w, map[string]bool{"ok": true})
}
