package main

// Block or unblock an IP with the alias fwdash_blocklist.

import (
	"context"
	"encoding/json"
	"errors"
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

// errNoBlocklist: the alias fwdash_blocklist has not been created, so
// "Block this IP" is not set up (it is optional).
var errNoBlocklist = fmt.Errorf("alias %s does not exist in OPNsense", blocklistAlias)

func (a *App) blocklistUUID(ctx context.Context) (string, error) {
	uuid, err := a.aliasUUID(ctx, blocklistAlias) // OPNsense answers [] for a missing alias
	if err != nil {
		return "", err
	}
	if uuid == "" {
		return "", errNoBlocklist
	}
	return uuid, nil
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
		Setup  bool   `json:"setup"` // the user agreed to create the alias and rule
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
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	res, err := a.blockAddr(ctx, ip, req.Remove, req.Setup)
	switch {
	case errors.Is(err, errNoBlocklist) && !req.Remove:
		jsonErr(w, 409, "setup needed: "+err.Error())
	case err != nil:
		jsonErr(w, 502, err.Error())
	default:
		writeJSON(w, res)
	}
}

type blockResult struct {
	OK          bool `json:"ok"`
	Blocklisted bool `json:"blocklisted"`
	Count       int  `json:"count"`
	Created     bool `json:"created,omitempty"`
}

// blockAddr puts an address on the blocklist or takes it off. Without the alias it gives
// errNoBlocklist, unless setup says that the user agreed to create it.
func (a *App) blockAddr(ctx context.Context, ip net.IP, remove, setup bool) (blockResult, error) {
	var no blockResult
	if isPrivate(ip) && !remove {
		return no, fmt.Errorf("refusing to block a private/LAN address")
	}
	ipS := ip.String()
	blockMu.Lock()
	defer blockMu.Unlock()
	uuid, err := a.blocklistUUID(ctx)
	if errors.Is(err, errNoBlocklist) && !remove && setup {
		if err := a.setupBlocklist(ctx, ipS); err != nil {
			return no, err
		}
		log.Printf("blocklist: created alias %s and its WAN rule, with %s", blocklistAlias, ipS)
		return blockResult{OK: true, Blocklisted: true, Count: 1, Created: true}, nil
	}
	if err != nil {
		return no, err
	}
	if setup && !remove { // the alias was made last time, but was its rule?
		ok, err := a.hasBlockRule(ctx)
		if err == nil && !ok {
			err = a.addBlockRule(ctx)
		}
		if err != nil {
			return no, err
		}
	}
	list, err := a.blocklist(ctx)
	if err != nil {
		return no, err
	}
	set := map[string]bool{}
	for _, x := range list {
		set[x] = true
	}
	if remove {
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
	if err := a.opn.Post(ctx, "/api/firewall/alias/set_item/"+uuid, body, &res); err != nil {
		return no, err
	}
	if res.Result != "saved" {
		return no, fmt.Errorf("OPNsense did not save the alias (result: %s)", res.Result)
	}
	if err := a.opn.Post(ctx, "/api/firewall/alias/reconfigure", nil, nil); err != nil {
		return no, fmt.Errorf("saved, but applying failed: %w", err)
	}
	log.Printf("blocklist: %s %s (now %d entries)", map[bool]string{true: "removed", false: "added"}[remove], ipS, len(content))
	return blockResult{OK: true, Blocklisted: !remove, Count: len(content)}, nil
}

const blockRuleDesc = "fwdash: blocked addresses"

// setupBlocklist creates the alias fwdash_blocklist holding the first
// address, and a rule at the top of WAN that blocks traffic from it, then
// applies both. Called only after the user confirmed it.
func (a *App) setupBlocklist(ctx context.Context, first string) error {
	aliasMu.Lock()
	defer aliasMu.Unlock()
	var res struct {
		Result      string         `json:"result"`
		Validations map[string]any `json:"validations"`
	}
	al := map[string]any{"alias": map[string]any{"enabled": "1", "name": blocklistAlias, "type": "host", "content": first,
		"description": "Addresses blocked from fwdash"}}
	if err := a.opn.Post(ctx, "/api/firewall/alias/add_item", al, &res); err != nil {
		return err
	}
	if res.Result != "saved" {
		return fmt.Errorf("OPNsense refused alias %s: %v", blocklistAlias, res.Validations)
	}
	if err := a.opn.Post(ctx, "/api/firewall/alias/reconfigure", nil, nil); err != nil {
		return fmt.Errorf("alias saved, but applying failed: %w", err)
	}
	return a.addBlockRule(ctx)
}

// hasBlockRule: any rule with the alias counts, as you may have made your own.
func (a *App) hasBlockRule(ctx context.Context) (bool, error) {
	var r struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := a.opn.Get(ctx, "/api/firewall/filter/search_rule", &r); err != nil {
		return false, err
	}
	for _, x := range r.Rows {
		if x["source_net"] == blocklistAlias || x["destination_net"] == blocklistAlias || x["description"] == blockRuleDesc {
			return true, nil
		}
	}
	return false, nil
}

func (a *App) addBlockRule(ctx context.Context) error {
	var res struct {
		Result      string         `json:"result"`
		Validations map[string]any `json:"validations"`
	}
	rule := map[string]any{"rule": map[string]any{
		"enabled": "1", "sequence": "1", "action": "block", "quick": "1",
		"interface": "wan", "direction": "in", "ipprotocol": "inet46", "protocol": "any",
		"source_net": blocklistAlias, "source_not": "0", "destination_net": "any",
		"log": "1", "description": blockRuleDesc,
	}}
	if err := a.opn.Post(ctx, "/api/firewall/filter/add_rule", rule, &res); err != nil {
		return fmt.Errorf("alias created, but adding the rule failed: %w", err)
	}
	if res.Result != "saved" {
		return fmt.Errorf("alias created, but OPNsense refused the rule: %v", res.Validations)
	}
	if err := a.opn.Post(ctx, "/api/firewall/filter/apply", nil, nil); err != nil {
		return fmt.Errorf("rule saved, but applying failed: %w", err)
	}
	return nil
}
