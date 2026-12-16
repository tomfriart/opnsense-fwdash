package main

// GeoIP: which countries the firewall blocks, and allowing or blocking a
// country from the map.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"
)

func (a *App) pollBlocked(ctx context.Context) error {
	var al, ru json.RawMessage
	if err := a.opn.Get(ctx, "/api/firewall/alias/search_item", &al); err != nil {
		return err
	}
	if err := a.opn.Get(ctx, "/api/firewall/filter/search_rule", &ru); err != nil {
		return err
	}
	b, err := ParseBlocked(al, ru)
	if err != nil {
		return err
	}
	b.Exceptions = exceptionsIn(b, func(ip string) string { return a.geo.Lookup(ip).CC })
	b.Updated = time.Now().UnixMilli()
	a.mu.Lock()
	a.blocked = b
	a.mu.Unlock()
	a.hub.Send("blocked", b)
	return nil
}

// ---------- allow or block a country from the map ----------

func (a *App) handleGeoEdit(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		CC    string `json:"cc"`
		Block bool   `json:"block"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil {
		jsonErr(w, 400, "bad request")
		return
	}
	cc := strings.ToUpper(req.CC)
	if !regexp.MustCompile(`^[A-Z]{2}$`).MatchString(cc) {
		jsonErr(w, 400, "invalid country code")
		return
	}
	a.mu.RLock()
	bl := a.blocked
	a.mu.RUnlock()
	if bl.Mode == "" || len(bl.Aliases) != 1 {
		jsonErr(w, 400, "editing needs exactly one GeoIP alias in a block rule")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	aliasMu.Lock()
	defer aliasMu.Unlock()
	uuid, err := a.aliasUUID(ctx, bl.Aliases[0])
	if err != nil || uuid == "" {
		jsonErr(w, 502, fmt.Sprintf("alias %s not found: %v", bl.Aliases[0], err))
		return
	}
	content, err := a.aliasContent(ctx, uuid)
	if err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	set := map[string]bool{}
	for _, c := range content {
		set[c] = true
	}
	// allow-list: the alias holds allowed countries; deny-list: blocked ones
	inAlias := !req.Block
	if bl.Mode == "deny" {
		inAlias = req.Block
	}
	if inAlias {
		set[cc] = true
	} else {
		delete(set, cc)
	}
	if bl.Mode == "allow" && len(set) == 0 {
		jsonErr(w, 400, "refusing to remove the last allowed country: that would block inbound traffic from everywhere")
		return
	}
	list := make([]string, 0, len(set))
	for c := range set {
		list = append(list, c)
	}
	if err := a.setAliasContent(ctx, uuid, list); err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	log.Printf("geoip: %s %s in alias %s", map[bool]string{true: "blocked", false: "allowed"}[req.Block], cc, bl.Aliases[0])
	a.pollBlocked(ctx)
	writeJSON(w, map[string]any{"ok": true})
}
