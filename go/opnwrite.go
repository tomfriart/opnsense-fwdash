package main

// Writing to OPNsense: alias helpers, and remembering what fwdash changed
// itself, so its own changes don't raise alerts.

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

var aliasMu sync.Mutex // serialises read-modify-write of any alias

func (a *App) aliasUUID(ctx context.Context, name string) (string, error) {
	// OPNsense answers {"uuid": "..."} when the alias exists and [] when it does not
	var raw json.RawMessage
	if err := a.opn.Get(ctx, "/api/firewall/alias/get_alias_u_u_i_d/"+name, &raw); err != nil {
		return "", err
	}
	var r struct {
		UUID string `json:"uuid"`
	}
	if len(raw) > 0 && raw[0] == '{' {
		json.Unmarshal(raw, &r)
	}
	return r.UUID, nil
}

func (a *App) aliasContent(ctx context.Context, uuid string) ([]string, error) {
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

// setAliasContent saves the alias and applies alias changes (not the whole filter).
func (a *App) setAliasContent(ctx context.Context, uuid string, content []string) error {
	sort.Strings(content)
	noteOwnWrite()
	var res struct {
		Result string `json:"result"`
	}
	body := map[string]any{"alias": map[string]any{"content": strings.Join(content, "\n")}}
	if err := a.opn.Post(ctx, "/api/firewall/alias/set_item/"+uuid, body, &res); err != nil {
		return err
	}
	if res.Result != "saved" {
		return fmt.Errorf("OPNsense did not save the alias (result: %s)", res.Result)
	}
	if err := a.opn.Post(ctx, "/api/firewall/alias/reconfigure", nil, nil); err != nil {
		return fmt.Errorf("saved, but applying failed: %v", err)
	}
	return nil
}

// ---------- own actions ----------

var ownMu sync.Mutex
var ownWrites []int64               // times (ms) fwdash itself changed the OPNsense config
var svcActions = map[string]int64{} // service key -> time (ms) of a start/stop/restart from fwdash

func noteOwnWrite() {
	ownMu.Lock()
	defer ownMu.Unlock()
	ownWrites = append(ownWrites, time.Now().UnixMilli())
	if len(ownWrites) > 100 {
		ownWrites = ownWrites[len(ownWrites)-100:]
	}
}

// ownChange: a config backup made within a minute after fwdash wrote to OPNsense.
func ownChange(ts int64) bool {
	ownMu.Lock()
	defer ownMu.Unlock()
	for _, w := range ownWrites {
		if ts >= w-5000 && ts <= w+60000 {
			return true
		}
	}
	return false
}

func (a *App) markSvcAction(key string) {
	ownMu.Lock()
	defer ownMu.Unlock()
	svcActions[key] = time.Now().UnixMilli()
}

func (a *App) recentSvcAction(key string) bool {
	ownMu.Lock()
	defer ownMu.Unlock()
	return time.Now().UnixMilli()-svcActions[key] < 3*60*1000
}
