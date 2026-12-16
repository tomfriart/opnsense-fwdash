package main

// Sinkhole on OPNsense: per configured device an alias with its destinations
// and two port forwards to the sink (TCP/UDP on any port, and ping); once,
// an outbound NAT rule so replies from the sink go back through the firewall.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const sinkTag, sinkReturnDesc = "fwdash_sink", "fwdash: sinkhole return path"

var errSnatAutomatic = errors.New("outbound NAT is automatic: switch it to hybrid in Firewall → NAT → Outbound")

func sinkRuleDesc(ip string) (tcp, ping string) {
	return "fwdash: sinkhole " + ip, "fwdash: sinkhole " + ip + " (ping)"
}

// sinkResolve looks up a domain's addresses, to close a device's open connections to it.
var sinkResolve = func(ctx context.Context, host string) []string {
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil {
		return nil
	}
	var out []string
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}

// ifaceKeyOf gives the OPNsense interface key (lan, opt2) whose subnet holds ip.
func (a *App) ifaceKeyOf(ip string) string {
	p := net.ParseIP(ip)
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, n := range a.ifnets {
		if p != nil && n.net.Contains(p) {
			for k, d := range a.ifdevs {
				if d == n.device {
					return k
				}
			}
		}
	}
	return ""
}

// snatMode reads the outbound NAT mode: automatic, hybrid, advanced or disabled.
func (a *App) snatMode(ctx context.Context) (string, error) {
	var r struct {
		Filter struct {
			General struct {
				Mode map[string]struct {
					Selected int `json:"selected"`
				} `json:"snat_mode"`
			} `json:"general"`
		} `json:"filter"`
	}
	if err := a.opn.Get(ctx, "/api/firewall/source_nat/get", &r); err != nil {
		return "", err
	}
	for m, v := range r.Filter.General.Mode {
		if v.Selected == 1 {
			return m, nil
		}
	}
	return "", errors.New("could not read the outbound NAT mode")
}

// natRows lists rules of a NAT kind ("d_nat" or "source_nat") as uuid -> description.
func (a *App) natRows(ctx context.Context, kind string) (map[string]string, error) {
	var r struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := a.opn.Get(ctx, "/api/firewall/"+kind+"/search_rule", &r); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, x := range r.Rows {
		u, _ := x["uuid"].(string)
		d, _ := x["descr"].(string)
		if d == "" {
			d, _ = x["description"].(string)
		}
		out[u] = d
	}
	return out, nil
}

// opnSave posts a create/update and turns a refusal into an error with OPNsense's reasons.
func (a *App) opnSave(ctx context.Context, path string, body any) error {
	var res struct {
		Result      string         `json:"result"`
		Validations map[string]any `json:"validations"`
	}
	if err := a.opn.Post(ctx, path, body, &res); err != nil {
		return err
	}
	if res.Result != "saved" && res.Result != "deleted" {
		return fmt.Errorf("OPNsense refused %s: %v", path, res.Validations)
	}
	return nil
}

// sinkSync makes OPNsense match a.more.Sinkhole[ip]. Caller holds aliasMu.
func (a *App) sinkSync(ctx context.Context, ip string) error {
	a.mu.RLock()
	ds := append([]SinkDest(nil), a.more.Sinkhole[ip]...)
	devices := len(a.more.Sinkhole)
	a.mu.RUnlock()
	alias := sinkAliasName(ip)
	descTCP, descPing := sinkRuleDesc(ip)
	uuid, err := a.aliasUUID(ctx, alias)
	if err != nil {
		return err
	}
	dnat, err := a.natRows(ctx, "d_nat")
	if err != nil {
		return err
	}
	snat, err := a.natRows(ctx, "source_nat")
	if err != nil {
		return err
	}
	find := func(rows map[string]string, desc string) string {
		for u, d := range rows {
			if d == desc {
				return u
			}
		}
		return ""
	}
	if len(ds) == 0 { // remove the device's objects, and the return path when no device is left
		changed := false
		for _, d := range []string{descTCP, descPing} {
			if u := find(dnat, d); u != "" {
				if err := a.opnSave(ctx, "/api/firewall/d_nat/del_rule/"+u, nil); err != nil {
					return err
				}
				changed = true
			}
		}
		if u := find(snat, sinkReturnDesc); u != "" && devices == 0 {
			if err := a.opnSave(ctx, "/api/firewall/source_nat/del_rule/"+u, nil); err != nil {
				return err
			}
			changed = true
		}
		if changed {
			if err := a.opn.Post(ctx, "/api/firewall/filter/apply", nil, nil); err != nil {
				return fmt.Errorf("rules removed, but applying failed: %v", err)
			}
		}
		if uuid != "" {
			if err := a.opnSave(ctx, "/api/firewall/alias/del_item/"+uuid, nil); err != nil {
				return err
			}
			return a.opn.Post(ctx, "/api/firewall/alias/reconfigure", nil, nil)
		}
		return nil
	}

	devIf, sinkIf := a.ifaceKeyOf(ip), a.ifaceKeyOf(a.sink.IP)
	if devIf == "" || sinkIf == "" {
		return fmt.Errorf("could not work out which interface %s or the sink %s is on yet; try again in a minute", ip, a.sink.IP)
	}
	content := sinkAliasContent(ds)
	if uuid == "" {
		body := map[string]any{"alias": map[string]any{"enabled": "1", "name": alias, "type": "host",
			"content": strings.Join(content, "\n"), "description": "fwdash sinkhole: destinations of " + ip}}
		if err := a.opnSave(ctx, "/api/firewall/alias/add_item", body); err != nil {
			return err
		}
		if err := a.opn.Post(ctx, "/api/firewall/alias/reconfigure", nil, nil); err != nil {
			return err
		}
	} else if err := a.setAliasContent(ctx, uuid, content); err != nil {
		return err
	}
	apply := false
	for _, r := range []struct{ desc, proto, port string }{{descTCP, "tcp/udp", strconv.Itoa(a.sink.Port)}, {descPing, "icmp", ""}} {
		if find(dnat, r.desc) != "" {
			continue
		}
		rule := map[string]any{"rule": map[string]any{
			"disabled": "0", "interface": devIf, "ipprotocol": "inet", "protocol": r.proto,
			"source": map[string]any{"network": ip}, "destination": map[string]any{"network": alias},
			"target": a.sink.IP, "local-port": r.port, "log": "1", "pass": "pass", "tag": sinkTag, "descr": r.desc,
		}}
		if err := a.opnSave(ctx, "/api/firewall/d_nat/add_rule", rule); err != nil {
			return err
		}
		apply = true
	}
	if find(snat, sinkReturnDesc) == "" {
		// only packets a sinkhole rule tagged: other traffic to the docker host keeps its source
		rule := map[string]any{"rule": map[string]any{
			"enabled": "1", "interface": sinkIf, "ipprotocol": "inet", "protocol": "any",
			"source_net": "any", "destination_net": a.sink.IP, "target": sinkIf + "ip", "tagged": sinkTag,
			"description": sinkReturnDesc,
		}}
		if err := a.opnSave(ctx, "/api/firewall/source_nat/add_rule", rule); err != nil {
			return err
		}
		apply = true
	}
	if apply {
		if err := a.opn.Post(ctx, "/api/firewall/filter/apply", nil, nil); err != nil {
			return fmt.Errorf("rules saved, but applying failed: %v", err)
		}
	}
	return nil
}

// sinkKillStates closes the device's open connections to the given destinations,
// so they reconnect through the sink.
func (a *App) sinkKillStates(ctx context.Context, ip string, dests []string) {
	var nets []*net.IPNet
	addrs := map[string]bool{}
	for _, d := range dests {
		switch {
		case strings.Contains(d, "/"):
			if _, n, err := net.ParseCIDR(d); err == nil {
				nets = append(nets, n)
			}
		case net.ParseIP(d) != nil:
			addrs[d] = true
		default:
			for _, x := range sinkResolve(ctx, d) {
				addrs[x] = true
			}
		}
	}
	var raw json.RawMessage
	if a.opn.Post(ctx, "/api/diagnostics/firewall/query_states", map[string]any{"current": 1, "rowCount": 1000, "searchPhrase": ip}, &raw) != nil {
		return
	}
	states, err := ParseStates(raw)
	if err != nil {
		return
	}
	for _, c := range states {
		if c.Src != ip || !stateID.MatchString(c.ID) {
			continue
		}
		hit := addrs[c.Dst]
		for _, n := range nets {
			hit = hit || n.Contains(net.ParseIP(c.Dst))
		}
		if hit {
			a.opn.Post(ctx, "/api/diagnostics/firewall/del_state/"+c.ID, nil, nil)
		}
	}
}

func (a *App) saveSinkhole() {
	a.mu.RLock()
	b, _ := json.Marshal(a.more.Sinkhole)
	a.mu.RUnlock()
	a.st.SetSetting("sinkhole", string(b))
	a.sendMore("sinkhole")
}

func (a *App) loadSinkhole() {
	m := map[string][]SinkDest{}
	json.Unmarshal([]byte(a.st.Setting("sinkhole")), &m)
	if m == nil {
		m = map[string][]SinkDest{}
	}
	a.mu.Lock()
	a.more.Sinkhole = m
	a.mu.Unlock()
}

// handleSinkhole adds or removes one destination of a device: POST {ip, dest, remove}.
func (a *App) handleSinkhole(w http.ResponseWriter, r *http.Request) {
	if a.sink == nil {
		jsonErr(w, 404, "sinkhole is off")
		return
	}
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		IP     string `json:"ip"`
		Dest   string `json:"dest"`
		Remove bool   `json:"remove"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048)).Decode(&req); err != nil {
		jsonErr(w, 400, "bad request")
		return
	}
	dev := net.ParseIP(req.IP)
	if dev == nil || dev.To4() == nil || !isPrivate(dev) {
		jsonErr(w, 400, "give a device's LAN IPv4 address")
		return
	}
	ip := dev.String()
	a.mu.RLock()
	self := a.fwIPs[ip]
	a.mu.RUnlock()
	if self || ip == a.sink.IP {
		jsonErr(w, 400, "that is the firewall or the sink itself")
		return
	}
	dest, err := parseSinkDest(req.Dest)
	if err != nil {
		jsonErr(w, 400, err.Error())
		return
	}
	if !req.Remove && a.ifaceKeyOf(ip) == "" {
		jsonErr(w, 400, "could not work out which interface "+ip+" is on")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	aliasMu.Lock()
	defer aliasMu.Unlock()
	a.mu.RLock()
	first := len(a.more.Sinkhole[ip]) == 0
	a.mu.RUnlock()
	if first && !req.Remove {
		mode, err := a.snatMode(ctx)
		if err != nil {
			jsonErr(w, 502, err.Error())
			return
		}
		if mode != "hybrid" && mode != "advanced" {
			jsonErr(w, 409, errSnatAutomatic.Error())
			return
		}
	}
	a.mu.Lock()
	ds := a.more.Sinkhole[ip]
	idx := -1
	for i, d := range ds {
		if d.Dest == dest {
			idx = i
		}
	}
	switch {
	case req.Remove && idx >= 0:
		ds = append(ds[:idx:idx], ds[idx+1:]...)
	case !req.Remove && idx < 0:
		ds = append(ds, SinkDest{Dest: dest, Added: time.Now().UnixMilli()})
	}
	if len(ds) == 0 {
		delete(a.more.Sinkhole, ip)
	} else {
		a.more.Sinkhole[ip] = ds
	}
	a.mu.Unlock()
	if err := a.sinkSync(ctx, ip); err != nil {
		a.loadSinkhole()        // back to what was saved
		_ = a.sinkSync(ctx, ip) // and undo what was created on OPNsense
		jsonErr(w, 502, err.Error())
		return
	}
	a.saveSinkhole()
	if !req.Remove {
		a.sinkKillStates(ctx, ip, []string{dest})
	}
	log.Printf("sinkhole: %s %s for %s", map[bool]string{true: "removed", false: "added"}[req.Remove], dest, ip)
	writeJSON(w, map[string]any{"ok": true})
}

// handleSinkSetup tells the page what the first destination of a device will create.
func (a *App) handleSinkSetup(w http.ResponseWriter, r *http.Request) {
	if a.sink == nil {
		jsonErr(w, 404, "sinkhole is off")
		return
	}
	if d := r.URL.Query().Get("dest"); d != "" { // check the input before asking to set anything up
		if _, err := parseSinkDest(d); err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	mode, err := a.snatMode(ctx)
	if err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	snat, err := a.natRows(ctx, "source_nat")
	if err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	hasReturn := false
	for _, d := range snat {
		hasReturn = hasReturn || d == sinkReturnDesc
	}
	ip := r.URL.Query().Get("ip")
	writeJSON(w, map[string]any{"snatMode": mode, "snatOK": mode == "hybrid" || mode == "advanced", "returnPath": hasReturn,
		"alias": sinkAliasName(ip), "deviceIf": a.ifaceKeyOf(ip), "sinkIf": a.ifaceKeyOf(a.sink.IP), "sink": fmt.Sprintf("%s:%d", a.sink.IP, a.sink.Port)})
}

// sinkApplyLearned puts newly learned addresses in the devices' aliases and
// closes the devices' open connections to them.
func (a *App) sinkApplyLearned(learned map[string][]string) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	aliasMu.Lock()
	defer aliasMu.Unlock()
	for ip, addrs := range learned {
		if err := a.sinkSync(ctx, ip); err != nil {
			log.Printf("sinkhole: learned %v for %s, but updating OPNsense failed: %v", addrs, ip, err)
			continue // stays stored; the next change or learned address syncs it again
		}
		a.sinkKillStates(ctx, ip, addrs)
		log.Printf("sinkhole: learned %v for %s", addrs, ip)
	}
	a.saveSinkhole()
}
