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
var ownPosts = map[string]int64{}   // API path -> time (ms) fwdash last posted to it
var svcActions = map[string]int64{} // service key -> time (ms) of a start/stop/restart from fwdash

// notePost remembers every POST to OPNsense. A config backup is fwdash's own
// when OPNsense names that same path as its cause (the backup's description).
func notePost(path string) {
	now := time.Now().UnixMilli()
	ownMu.Lock()
	defer ownMu.Unlock()
	ownPosts[path] = now
	if len(ownPosts) > 200 {
		for p, t := range ownPosts {
			if now-t > 10*60*1000 {
				delete(ownPosts, p)
			}
		}
	}
}

// ownChange: a config backup caused by a request fwdash itself sent, within
// a minute of it. A change someone else made in that minute is still news.
func ownChange(c ConfigChange) bool {
	path := c.Path
	if path == "" {
		path, _, _ = strings.Cut(c.Desc, " ")
	}
	ownMu.Lock()
	defer ownMu.Unlock()
	t, ok := ownPosts[path]
	return ok && c.TS >= t-5000 && c.TS <= t+60000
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
