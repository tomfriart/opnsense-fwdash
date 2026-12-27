package main

// Sinkhole on OPNsense: per configured device an alias with its destinations
// and two port forwards to the sink (TCP/UDP on any port, and ping); once,
// an outbound NAT rule so replies from the sink go back through the firewall,
// and a filter rule that lets that traffic out without logging it (it would
// otherwise fill the log through "let out anything from firewall host itself").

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

const sinkTag, sinkReturnDesc, sinkQuietDesc = "fwdash_sink", "fwdash: sinkhole return path", "fwdash: sinkhole quiet return path"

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

// ifaceNameOf is the interface an address is on, by the name it has in OPNsense.
func (a *App) ifaceNameOf(ip string) string {
	k := a.ifaceKeyOf(ip)
	a.mu.RLock()
	defer a.mu.RUnlock()
	if n := a.ifkeys[k]; n != "" {
		return n
	}
	return k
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

// fieldValue reads a field of get_rule: text, or the selected key of an option field.
func fieldValue(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case map[string]any:
		for k, o := range x {
			if m, ok := o.(map[string]any); ok && fmt.Sprint(m["selected"]) == "1" {
				return k
			}
		}
	}
	return ""
}

// addNATRule saves a rule and reads it back: a field OPNsense dropped (an
// unknown key is ignored, not refused) would change what the rule matches, so
// such a rule is deleted again. want maps field -> value.
func (a *App) addNATRule(ctx context.Context, kind string, rule map[string]any, want map[string]string) error {
	var res struct {
		Result      string         `json:"result"`
		UUID        string         `json:"uuid"`
		Validations map[string]any `json:"validations"`
	}
	if err := a.opn.Post(ctx, "/api/firewall/"+kind+"/add_rule", map[string]any{"rule": rule}, &res); err != nil {
		return err
	}
	if res.Result != "saved" {
		return fmt.Errorf("OPNsense refused the %s rule: %v", kind, res.Validations)
	}
	var back struct {
		Rule map[string]any `json:"rule"`
	}
	err := a.opn.Get(ctx, "/api/firewall/"+kind+"/get_rule/"+res.UUID, &back)
	for f, v := range want {
		if err == nil && fieldValue(back.Rule[f]) != v {
			err = fmt.Errorf("OPNsense saved the %s rule without %s=%q", kind, f, v)
		}
	}
	if err != nil {
		a.opn.Post(ctx, "/api/firewall/"+kind+"/del_rule/"+res.UUID, nil, nil)
		return err
	}
	return nil
}

// sinkSync makes OPNsense match a.more.Sinkhole[ip]. Caller holds aliasMu.
func (a *App) sinkSync(ctx context.Context, ip string) error {
	a.mu.RLock()
	ds := append([]SinkDest(nil), a.more.Sinkhole[ip]...)
	for i := range ds {
		ds[i].Learned = append([]string(nil), ds[i].Learned...)
	}
	devices := len(a.more.Sinkhole)
	logWant := map[bool]string{true: "1", false: "0"}[a.more.SinkLog[ip]]
	a.mu.RUnlock()
	alias, dnsAlias := sinkAliasName(ip), sinkDNSAliasName(ip)
	descTCP, descPing := sinkRuleDesc(ip)
	uuid, err := a.aliasUUID(ctx, alias)
	if err != nil {
		return err
	}
	dnsUUID, err := a.aliasUUID(ctx, dnsAlias)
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
	frules, err := a.natRows(ctx, "filter")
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
		if u := find(frules, sinkQuietDesc); u != "" && devices == 0 {
			if err := a.opnSave(ctx, "/api/firewall/filter/del_rule/"+u, nil); err != nil {
				return err
			}
			changed = true
		}
		if changed {
			if err := a.opn.Post(ctx, "/api/firewall/filter/apply", nil, nil); err != nil {
				return fmt.Errorf("rules removed, but applying failed: %v", err)
			}
		}
		deleted := false
		for _, u := range []string{uuid, dnsUUID} { // the network alias first: it holds the other
			if u != "" {
				if err := a.opnSave(ctx, "/api/firewall/alias/del_item/"+u, nil); err != nil {
					return err
				}
				deleted = true
			}
		}
		if deleted {
			return a.opn.Post(ctx, "/api/firewall/alias/reconfigure", nil, nil)
		}
		return nil
	}

	devIf, sinkIf := a.ifaceKeyOf(ip), a.ifaceKeyOf(a.sink.IP)
	if devIf == "" {
		return fmt.Errorf("could not work out which interface %s is on yet; try again in a minute", ip)
	}
	if sinkIf == "" {
		return fmt.Errorf("the sink %s is not on one of the firewall's networks: SINK must be the docker host's address on such a network", a.sink.IP)
	}
	nets, domains := sinkAliasParts(ds)
	nets = append(nets, dnsAlias)
	created := false
	for _, x := range []struct {
		name, uuid, typ string
		content         []string
	}{{dnsAlias, dnsUUID, "host", domains}, {alias, uuid, "network", nets}} {
		if x.uuid != "" {
			if err := a.setAliasContent(ctx, x.uuid, x.content); err != nil {
				return err
			}
			continue
		}
		body := map[string]any{"alias": map[string]any{"enabled": "1", "name": x.name, "type": x.typ,
			"content": strings.Join(x.content, "\n"), "description": "fwdash sinkhole: destinations of " + ip}}
		if err := a.opnSave(ctx, "/api/firewall/alias/add_item", body); err != nil {
			return err
		}
		created = true
	}
	if created {
		if err := a.opn.Post(ctx, "/api/firewall/alias/reconfigure", nil, nil); err != nil {
			return err
		}
	}
	apply := false
	for _, r := range []struct{ desc, proto, port string }{{descTCP, "tcp/udp", strconv.Itoa(a.sink.Port)}, {descPing, "icmp", ""}} {
		if u := find(dnat, r.desc); u != "" {
			// logging switched in fwdash, or a rule made when it was always on
			var back struct {
				Rule map[string]any `json:"rule"`
			}
			if a.opn.Get(ctx, "/api/firewall/d_nat/get_rule/"+u, &back) == nil && fieldValue(back.Rule["log"]) != logWant {
				if err := a.opnSave(ctx, "/api/firewall/d_nat/set_rule/"+u, map[string]any{"rule": map[string]any{"log": logWant}}); err != nil {
					return err
				}
				apply = true
			}
			continue
		}
		rule := map[string]any{
			"disabled": "0", "interface": devIf, "ipprotocol": "inet", "protocol": r.proto,
			"source": map[string]any{"network": ip}, "destination": map[string]any{"network": alias},
			"target": a.sink.IP, "local-port": r.port, "log": logWant, "pass": "pass", "tag": sinkTag, "descr": r.desc,
		}
		if err := a.addNATRule(ctx, "d_nat", rule, map[string]string{"tag": sinkTag, "pass": "pass"}); err != nil {
			return err
		}
		apply = true
	}
	if find(snat, sinkReturnDesc) == "" {
		// only packets a sinkhole rule tagged: other traffic to the docker host keeps its source
		rule := map[string]any{
			"enabled": "1", "interface": sinkIf, "ipprotocol": "inet", "protocol": "any",
			"source_net": "any", "destination_net": a.sink.IP, "target": sinkIf + "ip", "tagged": sinkTag,
			"description": sinkReturnDesc,
		}
		if err := a.addNATRule(ctx, "source_nat", rule, map[string]string{"tagged": sinkTag}); err != nil {
			return err
		}
		apply = true
	}
	if find(frules, sinkQuietDesc) == "" {
		// quick, so it decides before OPNsense's logged non-quick "let out anything" rule
		rule := map[string]any{
			"enabled": "1", "action": "pass", "quick": "1", "interface": sinkIf, "direction": "out", "ipprotocol": "inet",
			"protocol": "any", "source_net": "any", "destination_net": a.sink.IP, "tagged": sinkTag, "log": "0",
			"description": sinkQuietDesc,
		}
		if err := a.addNATRule(ctx, "filter", rule, map[string]string{"tagged": sinkTag, "direction": "out"}); err != nil {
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

// sinkSetLog switches logging of a device's redirected traffic.
func (a *App) sinkSetLog(w http.ResponseWriter, r *http.Request, ip string, on bool) {
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	aliasMu.Lock()
	defer aliasMu.Unlock()
	a.mu.Lock()
	if len(a.more.Sinkhole[ip]) == 0 {
		a.mu.Unlock()
		jsonErr(w, 400, "this device has no sinkhole: add a destination first")
		return
	}
	old := a.more.SinkLog[ip]
	a.more.SinkLog[ip] = on
	a.mu.Unlock()
	if err := a.sinkSync(ctx, ip); err != nil {
		a.mu.Lock()
		a.more.SinkLog[ip] = old
		a.mu.Unlock()
		a.sinkMark(ip) // retried in the background with the old choice
		jsonErr(w, 502, err.Error())
		return
	}
	a.saveSinkhole()
	log.Printf("sinkhole: logging %s for %s", map[bool]string{true: "on", false: "off"}[on], ip)
	writeJSON(w, map[string]any{"ok": true})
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
	l, _ := json.Marshal(a.more.SinkLog)
	a.mu.RUnlock()
	a.st.SetSetting("sinkhole", string(b))
	a.st.SetSetting("sinkLog", string(l))
	a.sendMore("sinkhole")
	a.sendMore("sinkLog")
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
		Log    *bool  `json:"log"` // log this device's redirected traffic; alone (no dest) it only switches that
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
	if req.Dest == "" && req.Log != nil {
		a.sinkSetLog(w, r, ip, *req.Log)
		return
	}
	dest, err := parseSinkDest(req.Dest)
	if err == nil && !req.Remove {
		err = a.sinkDestAllowed(dest)
	}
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
	old, had := a.more.Sinkhole[ip]
	oldLog, hadLog := a.more.SinkLog[ip]
	if req.Log != nil {
		a.more.SinkLog[ip] = *req.Log
	}
	ds := append([]SinkDest(nil), old...)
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
		delete(a.more.SinkLog, ip)
	} else {
		a.more.Sinkhole[ip] = ds
	}
	a.mu.Unlock()
	if err := a.sinkSync(ctx, ip); err != nil {
		a.mu.Lock() // back to what it was, for this device only
		if had {
			a.more.Sinkhole[ip] = old
		} else {
			delete(a.more.Sinkhole, ip)
		}
		if hadLog {
			a.more.SinkLog[ip] = oldLog
		} else {
			delete(a.more.SinkLog, ip)
		}
		a.mu.Unlock()
		msg := err.Error()
		if cerr := a.sinkSync(ctx, ip); cerr != nil { // and undo what was created on OPNsense
			a.sinkMark(ip)
			msg += fmt.Sprintf("; cleanup failed too (%v): check aliases %s and %s, and the NAT rules \"fwdash: sinkhole %s\"", cerr, sinkAliasName(ip), sinkDNSAliasName(ip), ip)
			log.Printf("sinkhole: %s", msg)
		}
		jsonErr(w, 502, msg)
		return
	}
	delete(a.sinkDirty, ip)
	a.saveSinkhole()
	if !req.Remove {
		afterApply(ctx, func(ctx context.Context) { a.sinkKillStates(ctx, ip, []string{dest}) })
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
	ipq := net.ParseIP(r.URL.Query().Get("ip"))
	if ipq == nil || ipq.To4() == nil || !isPrivate(ipq) {
		jsonErr(w, 400, "give a device's LAN IPv4 address")
		return
	}
	if d := r.URL.Query().Get("dest"); d != "" { // check the input before asking to set anything up
		d, err := parseSinkDest(d)
		if err == nil {
			err = a.sinkDestAllowed(d)
		}
		if err != nil {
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
	ip := ipq.String()
	writeJSON(w, map[string]any{"snatMode": mode, "snatOK": mode == "hybrid" || mode == "advanced", "returnPath": hasReturn,
		"alias": sinkAliasName(ip), "deviceIf": a.ifaceNameOf(ip), "sinkIf": a.ifaceNameOf(a.sink.IP), "sink": fmt.Sprintf("%s:%d", a.sink.IP, a.sink.Port)})
}

// sinkApplyLearned puts newly learned addresses in the devices' aliases and
// closes the devices' open connections to them. A device whose sync fails is
// retried every minute.
func (a *App) sinkApplyLearned(parent context.Context, learned map[string][]string) {
	if parent == nil {
		parent = context.Background()
	}
	aliasMu.Lock()
	defer aliasMu.Unlock()
	ctx, cancel := context.WithTimeout(parent, 60*time.Second) // after the lock: waiting for it does not eat the time
	defer cancel()
	for ip, addrs := range learned {
		if err := a.sinkSync(ctx, ip); err != nil {
			a.sinkMark(ip)
			log.Printf("sinkhole: learned %v for %s, updating OPNsense failed (retrying every minute): %v", addrs, ip, err)
			continue
		}
		delete(a.sinkDirty, ip)
		a.sinkKillStates(ctx, ip, addrs)
		log.Printf("sinkhole: learned %v for %s", addrs, ip)
	}
	a.saveSinkhole()
}

// sinkMark asks for a device's objects to be synced again. Caller holds aliasMu.
func (a *App) sinkMark(ip string) {
	if a.sinkDirty == nil {
		a.sinkDirty = map[string]bool{}
	}
	a.sinkDirty[ip] = true
}

// sinkMarkAll queues every configured device, to compare with OPNsense after a start.
func (a *App) sinkMarkAll() {
	aliasMu.Lock()
	defer aliasMu.Unlock()
	a.mu.RLock()
	defer a.mu.RUnlock()
	for ip := range a.more.Sinkhole {
		a.sinkMark(ip)
	}
}

// sinkRetry syncs the devices whose last sync failed.
func (a *App) sinkRetry(ctx context.Context) error {
	aliasMu.Lock()
	defer aliasMu.Unlock()
	var last error
	for ip := range a.sinkDirty {
		if err := a.sinkSync(ctx, ip); err != nil {
			last = fmt.Errorf("sinkhole %s: %v", ip, err)
			continue
		}
		delete(a.sinkDirty, ip)
	}
	return last
}

// sinkDestAllowed refuses destinations that would cut the device off from its
// own network services or catch nearly everything.
func (a *App) sinkDestAllowed(dest string) error {
	if isDomainDest(dest) {
		return nil
	}
	ip, n, err := net.ParseCIDR(dest)
	if err != nil {
		ip = net.ParseIP(dest)
	}
	if n != nil {
		if ones, _ := n.Mask.Size(); ones < 8 {
			return fmt.Errorf("%s is too broad: use a network of /8 or smaller", dest)
		}
	}
	if ip.IsUnspecified() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
		return fmt.Errorf("%s is not an address a server has", dest)
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	for f := range a.fwIPs {
		if fi := net.ParseIP(f); fi != nil && (f == dest || n != nil && n.Contains(fi)) {
			return fmt.Errorf("%s is the firewall itself: the device would lose DNS and its gateway", dest)
		}
	}
	if s := net.ParseIP(a.sink.IP); dest == a.sink.IP || n != nil && n.Contains(s) {
		return fmt.Errorf("%s holds the sink itself", dest)
	}
	return nil
}
