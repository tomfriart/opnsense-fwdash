package main

// Configuration changes: the OPNsense backup list and the change notifications.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
)

type ConfigChange struct {
	ID   string `json:"id"` // backup file name, for the diff
	TS   int64  `json:"ts"`
	Desc string `json:"desc"`
	User string `json:"user"`
	Path string `json:"-"` // the description as OPNsense wrote it: the API path or page that made the change
}

func ParseBackups(b []byte) ([]ConfigChange, error) {
	var r struct {
		Items []struct {
			ID   string `json:"id"`
			Time string `json:"time"`
			Desc string `json:"description"`
			User string `json:"username"`
		} `json:"items"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	var out []ConfigChange
	for _, x := range r.Items {
		f, err := strconv.ParseFloat(x.Time, 64)
		if err != nil {
			continue
		}
		path := strings.TrimSuffix(x.Desc, " made changes")
		out = append(out, ConfigChange{ID: x.ID, TS: int64(f * 1000), Desc: prettyChange(path), User: x.User, Path: path})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TS > out[j].TS })
	return out, nil
}

func (a *App) pollConfig(ctx context.Context) error {
	var raw json.RawMessage
	if err := a.opn.Get(ctx, "/api/core/backup/backups/this", &raw); err != nil {
		return err
	}
	list, err := ParseBackups(raw)
	if err != nil || len(list) == 0 {
		return err
	}
	last, _ := strconv.ParseInt(a.st.Setting("lastConfigTS"), 10, 64)
	cfgs := list[:min(len(list), 20)]
	a.mu.Lock()
	a.configs = cfgs
	a.mu.Unlock()
	a.hub.Send("config", cfgs)
	dTitle, dBody, derr := a.snapshotAndDrift(ctx, list[0])
	if derr != nil {
		log.Printf("config snapshot: %v", derr)
	}
	if last == 0 {
		a.st.SetSetting("lastConfigTS", strconv.FormatInt(list[0].TS, 10))
		return nil
	}
	var fresh []ConfigChange
	for _, c := range list {
		if c.TS > last && !ownChange(c) { // changes fwdash made itself are not news
			fresh = append(fresh, c)
		}
	}
	if len(fresh) > 0 && derr != nil && a.snapFails < 3 {
		// without the new copy it's unknown whether an important setting
		// changed: try again at the next poll, then fall back to a plain notice
		a.snapFails++
		return derr
	}
	a.snapFails = 0
	a.st.SetSetting("lastConfigTS", strconv.FormatInt(list[0].TS, 10))
	if len(fresh) == 0 {
		return nil
	}
	if dTitle != "" && a.notif.Settings().Rules["config_drift"] {
		a.notif.Fire("config_drift", "drift:"+strconv.FormatInt(fresh[0].TS, 10), dTitle, dBody, true)
		return nil
	}
	if len(fresh) > 3 {
		a.notif.Fire("config_change", "cfg:"+strconv.FormatInt(fresh[0].TS, 10), "OPNsense configuration changed",
			fmt.Sprintf("%d changes, latest by %s: %s", len(fresh), fresh[0].User, fresh[0].Desc), false)
		return nil
	}
	for _, c := range fresh {
		a.notif.Fire("config_change", "cfg:"+strconv.FormatInt(c.TS, 10), "OPNsense configuration changed",
			c.User+": "+c.Desc, false)
	}
	return nil
}

// prettyChange turns "/api/firewall/filter/add_rule/<uuid>" into "firewall filter: add rule".
func prettyChange(d string) string {
	if !strings.HasPrefix(d, "/api/") {
		return d
	}
	parts := strings.Split(strings.Trim(d[5:], "/"), "/")
	if len(parts) < 3 {
		return d
	}
	return parts[0] + " " + parts[1] + ": " + strings.ReplaceAll(parts[2], "_", " ")
}
