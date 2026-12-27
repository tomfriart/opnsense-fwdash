package main

// Pausing internet for a device: the alias, the rule, and expiry.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"
)

const pauseAlias, lanNetsAlias, pauseRuleDesc = "fwdash_paused", "fwdash_lan_nets", "fwdash: paused devices (no internet)"

var errNoPause = fmt.Errorf("alias %s does not exist yet: set up pausing first", pauseAlias)

type pauseSetup struct {
	Ready     bool     `json:"ready"`
	Alias     bool     `json:"alias"`
	NetsAlias bool     `json:"netsAlias"`
	Rule      bool     `json:"rule"`
	Ifaces    []string `json:"ifaces"` // interface ids, e.g. lan, opt2
	IfNames   []string `json:"ifNames"`
	Covers    []string `json:"covers"` // interface ids the rule has now
}

// pauseStatus checks what exists in OPNsense and which interfaces the rule should cover.
func (a *App) pauseStatus(ctx context.Context) (pauseSetup, error) {
	var ps pauseSetup
	u1, err := a.aliasUUID(ctx, pauseAlias)
	if err != nil {
		return ps, err
	}
	u2, _ := a.aliasUUID(ctx, lanNetsAlias)
	ps.Alias, ps.NetsAlias = u1 != "", u2 != ""
	var r struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := a.opn.Get(ctx, "/api/firewall/filter/search_rule", &r); err != nil {
		return ps, err
	}
	// map interface names (LAN, IOT, LXC) to ids (lan, opt2, ...) from single-interface rules
	idOf := map[string]string{}
	for _, x := range r.Rows {
		id, _ := x["interface"].(string)
		name, _ := x["%interface"].(string)
		if id != "" && !strings.Contains(id, ",") && name != "" {
			idOf[strings.ToUpper(name)] = id
		}
		if d, _ := x["description"].(string); d == pauseRuleDesc {
			ps.Rule = true
			if fmt.Sprint(x["enabled"]) != "0" {
				ps.Covers = append(ps.Covers, strings.Split(id, ",")...)
			}
		}
	}
	a.mu.RLock()
	seen := map[string]bool{}
	for _, l := range a.leases {
		n := strings.ToUpper(l.Iface)
		if id, ok := idOf[n]; ok && !seen[id] && l.Iface != "" {
			seen[id] = true
			ps.Ifaces = append(ps.Ifaces, id)
			ps.IfNames = append(ps.IfNames, l.Iface)
		}
	}
	a.mu.RUnlock()
	ps.Ready = ps.Alias && ps.NetsAlias && ps.Rule
	return ps, nil
}

func (a *App) handlePauseSetup(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	ps, err := a.pauseStatus(ctx)
	if err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	if r.Method != "POST" {
		writeJSON(w, ps)
		return
	}
	if ps.Ready {
		writeJSON(w, ps)
		return
	}
	if len(ps.Ifaces) == 0 {
		jsonErr(w, 400, "could not work out the internal interfaces yet; try again in a minute")
		return
	}
	aliasMu.Lock()
	defer aliasMu.Unlock()
	add := func(name, typ, content, desc string) error {
		var res struct {
			Result      string         `json:"result"`
			Validations map[string]any `json:"validations"`
		}
		body := map[string]any{"alias": map[string]any{"enabled": "1", "name": name, "type": typ, "content": content, "description": desc}}
		if err := a.opn.Post(ctx, "/api/firewall/alias/add_item", body, &res); err != nil {
			return err
		}
		if res.Result != "saved" {
			return fmt.Errorf("OPNsense refused alias %s: %v", name, res.Validations)
		}
		return nil
	}
	if !ps.Alias {
		if err := add(pauseAlias, "host", "", "Devices paused by fwdash (no internet access)"); err != nil {
			jsonErr(w, 502, err.Error())
			return
		}
	}
	if !ps.NetsAlias {
		if err := add(lanNetsAlias, "network", "10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16", "Private networks (used by fwdash pause rule)"); err != nil {
			jsonErr(w, 502, err.Error())
			return
		}
	}
	if err := a.opn.Post(ctx, "/api/firewall/alias/reconfigure", nil, nil); err != nil {
		jsonErr(w, 502, "aliases saved, but applying failed: "+err.Error())
		return
	}
	if !ps.Rule {
		var res struct {
			Result      string         `json:"result"`
			Validations map[string]any `json:"validations"`
		}
		rule := map[string]any{"rule": map[string]any{
			"enabled": "1", "sequence": "1", "action": "block", "quick": "1",
			"interface": strings.Join(ps.Ifaces, ","), "direction": "in", "ipprotocol": "inet46", "protocol": "any",
			"source_net": pauseAlias, "source_not": "0",
			"destination_net": lanNetsAlias, "destination_not": "1", // everything except the local networks
			"log": "1", "description": pauseRuleDesc,
		}}
		if err := a.opn.Post(ctx, "/api/firewall/filter/add_rule", rule, &res); err != nil {
			jsonErr(w, 502, err.Error())
			return
		}
		if res.Result != "saved" {
			jsonErr(w, 502, fmt.Sprintf("OPNsense refused the rule: %v", res.Validations))
			return
		}
		if err := a.opn.Post(ctx, "/api/firewall/filter/apply", nil, nil); err != nil {
			jsonErr(w, 502, "rule saved, but applying failed: "+err.Error())
			return
		}
	}
	log.Printf("pause: created alias/rule on %v", ps.IfNames)
	ps, _ = a.pauseStatus(ctx)
	writeJSON(w, ps)
}

// syncPauseAlias rewrites the alias: devices paused by hand or by a schedule, and new ones that wait. Caller holds aliasMu.
func (a *App) syncPauseAlias(ctx context.Context) error {
	uuid, err := a.aliasUUID(ctx, pauseAlias)
	if err != nil {
		return err
	}
	if uuid == "" {
		return errNoPause
	}
	sched := a.scheduledNow(time.Now()) // SchedOn is empty until the schedules ran for the first time
	a.mu.RLock()
	var ips []string
	for ip := range sched {
		if _, on := a.more.SchedOn[ip]; !on && !slices.Contains(ips, ip) {
			ips = append(ips, ip)
		}
	}
	for ip := range a.more.Paused {
		if !slices.Contains(ips, ip) {
			ips = append(ips, ip)
		}
	}
	for ip := range a.more.SchedOn { // paused by a schedule right now
		if _, dup := a.more.Paused[ip]; !dup {
			ips = append(ips, ip)
		}
	}
	for _, h := range a.more.Held { // new devices that wait for approval
		for _, ip := range h.IPs {
			if !slices.Contains(ips, ip) {
				ips = append(ips, ip)
			}
		}
	}
	b, _ := json.Marshal(a.more.Paused)
	a.mu.RUnlock()
	if err := a.setAliasContent(ctx, uuid, ips); err != nil {
		return err
	}
	a.st.SetSetting("paused", string(b))
	a.sendMore("paused")
	return nil
}

func (a *App) handlePause(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		IP      string `json:"ip"`
		Minutes int    `json:"minutes"` // 0 = until resumed
		Resume  bool   `json:"resume"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil {
		jsonErr(w, 400, "bad request")
		return
	}
	ip := net.ParseIP(req.IP)
	if ip == nil || !isPrivate(ip) || req.Minutes < 0 || req.Minutes > 7*24*60 {
		jsonErr(w, 400, "give a LAN IP and 0-10080 minutes")
		return
	}
	if a.isFirewall(ip) {
		jsonErr(w, 400, "that is the firewall itself")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := a.pauseDevice(ctx, ip, req.Minutes, req.Resume); err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (a *App) isFirewall(ip net.IP) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.fwIPs[ip.String()]
}

// pauseDevice pauses the internet of a device (0 minutes: until resumed) or resumes it.
func (a *App) pauseDevice(ctx context.Context, ip net.IP, minutes int, resume bool) error {
	if !isPrivate(ip) || a.isFirewall(ip) {
		return fmt.Errorf("only a device on your own network can be paused")
	}
	ipS := ip.String()
	aliasMu.Lock()
	defer aliasMu.Unlock()
	a.mu.Lock()
	if resume {
		delete(a.more.Paused, ipS)
	} else if minutes == 0 {
		a.more.Paused[ipS] = 0
	} else {
		a.more.Paused[ipS] = time.Now().Add(time.Duration(minutes) * time.Minute).UnixMilli()
	}
	a.mu.Unlock()
	if err := a.syncPauseAlias(ctx); err != nil {
		a.loadPausedFromStore() // roll back the in-memory change
		return err
	}
	if !resume { // drop open connections so the pause takes effect immediately
		afterApply(ctx, func(ctx context.Context) {
			a.opn.Post(ctx, "/api/diagnostics/firewall/kill_states", map[string]string{"filter": ipS}, nil)
		})
	}
	log.Printf("pause: %s %s", map[bool]string{true: "resumed", false: "paused"}[resume], ipS)
	return nil
}

func (a *App) loadPausedFromStore() {
	m := map[string]int64{}
	json.Unmarshal([]byte(a.st.Setting("paused")), &m)
	a.mu.Lock()
	a.more.Paused = m
	a.mu.Unlock()
}

func (a *App) expirePauses(ctx context.Context) error {
	now := time.Now().UnixMilli()
	a.mu.RLock()
	due := false
	for _, until := range a.more.Paused {
		if until > 0 && until <= now {
			due = true
		}
	}
	a.mu.RUnlock()
	if !due {
		return nil
	}
	aliasMu.Lock()
	defer aliasMu.Unlock()
	a.mu.Lock()
	for ip, until := range a.more.Paused {
		if until > 0 && until <= now {
			delete(a.more.Paused, ip)
			log.Printf("pause: %s expired", ip)
		}
	}
	a.mu.Unlock()
	if err := a.syncPauseAlias(ctx); err != nil {
		// keep them listed as paused (they still are, on the firewall) and retry in 30 s
		a.loadPausedFromStore()
		return err
	}
	return nil
}
