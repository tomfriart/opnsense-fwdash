package main

// Block or unblock an IP with the alias fwdash_blocklist.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

const blocklistAlias = "fwdash_blocklist"

func (a *App) blocklistUUID(ctx context.Context) (string, error) {
	var r struct {
		UUID string `json:"uuid"`
	}
	if err := a.opn.Get(ctx, "/api/firewall/alias/get_alias_u_u_i_d/"+blocklistAlias, &r); err != nil {
		return "", err
	}
	if r.UUID == "" {
		return "", fmt.Errorf("alias %s does not exist in OPNsense", blocklistAlias)
	}
	return r.UUID, nil
}

func (a *App) blocklist(ctx context.Context) ([]string, error) {
	uuid, err := a.blocklistUUID(ctx)
	if err != nil {
		return nil, err
	}
	var r struct {
		Alias struct {
			Content map[string]struct {
				Selected int `json:"selected"`
			} `json:"content"`
		} `json:"alias"`
	}
	if err := a.opn.Get(ctx, "/api/firewall/alias/get_item/"+uuid, &r); err != nil {
		return nil, err
	}
	var out []string
	for k, v := range r.Alias.Content {
		if v.Selected == 1 && k != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out, nil
}

var blockMu sync.Mutex

func (a *App) handleBlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		IP     string `json:"ip"`
		Remove bool   `json:"remove"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		jsonErr(w, 400, "bad request")
		return
	}
	ip := net.ParseIP(req.IP)
	if ip == nil {
		jsonErr(w, 400, "invalid IP")
		return
	}
	if isPrivate(ip) && !req.Remove {
		jsonErr(w, 400, "refusing to block a private/LAN address")
		return
	}
	ipS := ip.String()
	blockMu.Lock()
	defer blockMu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	uuid, err := a.blocklistUUID(ctx)
	if err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	list, err := a.blocklist(ctx)
	if err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	set := map[string]bool{}
	for _, x := range list {
		set[x] = true
	}
	if req.Remove {
		delete(set, ipS)
	} else {
		set[ipS] = true
	}
	var content []string
	for k := range set {
		content = append(content, k)
	}
	sort.Strings(content)
	var res struct {
		Result string `json:"result"`
	}
	body := map[string]any{"alias": map[string]any{"content": strings.Join(content, "\n")}}
	noteOwnWrite()
	if err := a.opn.Post(ctx, "/api/firewall/alias/set_item/"+uuid, body, &res); err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	if res.Result != "saved" {
		jsonErr(w, 502, "OPNsense did not save the alias (result: "+res.Result+")")
		return
	}
	if err := a.opn.Post(ctx, "/api/firewall/alias/reconfigure", nil, nil); err != nil {
		jsonErr(w, 502, "saved, but applying failed: "+err.Error())
		return
	}
	log.Printf("blocklist: %s %s (now %d entries)", map[bool]string{true: "removed", false: "added"}[req.Remove], ipS, len(content))
	writeJSON(w, map[string]any{"ok": true, "blocklisted": !req.Remove, "count": len(content)})
}
