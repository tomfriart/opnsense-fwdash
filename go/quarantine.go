package main

// Holding back new devices: on the networks you choose, a device that fwdash never saw
// before has no internet until you approve it. Off by default.
//
// It uses the alias and the rule of "Pause internet" (pause.go), so a device that is held
// back still reaches your own networks. New means: not in the table of devices. What is on
// the network when you switch this on is known already, and so is what joins another network.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"
)

// Quarantine is the setting. Never lists what is not held back: addresses, networks, MACs.
type Quarantine struct {
	On    bool     `json:"on"`
	Nets  []string `json:"nets"` // interface keys, e.g. opt2
	Never []string `json:"never"`
}

// Held is a device that waits for approval.
type Held struct {
	IP     string   `json:"ip"`
	IPs    []string `json:"ips"` // every address it uses: these are in the alias
	Name   string   `json:"name"`
	Vendor string   `json:"vendor"`
	Iface  string   `json:"iface"`
	Key    string   `json:"key"` // of its interface
	Since  int64    `json:"since"`
}

const heldPeriod = 15 * time.Second // how often to look for new devices while this is on

func (a *App) loadHeld() {
	json.Unmarshal([]byte(a.st.Setting("quarantine")), &a.quar)
	a.more.Held = map[string]Held{}
	json.Unmarshal([]byte(a.st.Setting("held")), &a.more.Held)
	if a.more.Held == nil {
		a.more.Held = map[string]Held{}
	}
	// write the alias once after a start, also when nobody waits any more: fwdash may have
	// stopped before OPNsense had the last change
	a.heldDirty = a.st.Setting("held") != ""
	a.heldKill = map[string]int{}
	for _, h := range a.more.Held {
		for _, ip := range h.IPs {
			a.heldKill[ip] = 0
		}
	}
}

func (a *App) saveHeld() error {
	a.mu.RLock()
	b, _ := json.Marshal(a.more.Held)
	a.mu.RUnlock()
	return a.st.SetSetting("held", string(b))
}

func (a *App) quarantine() Quarantine {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.quar
}

// pollHeld looks for new devices more often than once a minute.
func (a *App) pollHeld(ctx context.Context) error {
	a.devMu.Lock()
	recent := time.Since(a.devAt) < heldPeriod*2/3
	a.devMu.Unlock()
	if !a.quarantine().On || recent {
		return nil
	}
	return a.pollDevices(ctx)
}

// localMAC: made up by software (a container, a bridge, a phone that hides itself), not
// given by a factory.
func localMAC(mac string) bool {
	m, err := net.ParseMAC(mac)
	return err == nil && m[0]&2 != 0
}

// holdNew picks the new devices to hold back and stores them. It runs before they are
// stored as devices, so none slips through when fwdash stops in between.
func (a *App) holdNew(ctx context.Context, known map[string]Device, leases []Lease, present map[string]bool, now time.Time) (map[string]Held, error) {
	q := a.quarantine()
	if !q.On || len(known) == 0 { // none known: fwdash sees this network for the first time
		return nil, nil
	}
	held, looked := map[string]Held{}, false
	for _, l := range leases {
		if _, ok := known[l.MAC]; ok {
			continue
		}
		key := a.heldKey(l)
		if key == "" && !looked { // fwdash just started, or the network was just made or changed
			looked = true
			a.loadInterfaces(ctx)
			key = a.heldKey(l)
		}
		a.mu.RLock()
		blind := len(a.ifnets) == 0
		a.mu.RUnlock()
		if blind {
			return nil, fmt.Errorf("the networks of OPNsense are not known yet")
		}
		if !slices.Contains(q.Nets, key) || a.neverHeld(q, l.MAC, l.IP) {
			continue
		}
		if old := a.sameMachine(l, known, leases, present); old != "" {
			log.Printf("new devices: %s is %s with another MAC address, not held back", l.MAC, old)
			continue
		}
		held[l.MAC] = Held{IP: l.IP, IPs: []string{l.IP}, Name: l.Hostname, Vendor: l.Vendor, Iface: l.Iface, Key: key, Since: now.UnixMilli()}
	}
	if len(held) == 0 {
		return nil, nil
	}
	aliasMu.Lock() // an approval that is busy would take this for its own work, and say it is done
	defer aliasMu.Unlock()
	a.mu.Lock()
	for m, h := range held {
		if !a.quar.On || !slices.Contains(a.quar.Nets, h.Key) || neverListed(a.quar, m, h.IP) { // changed meanwhile
			delete(held, m)
			continue
		}
		a.more.Held[m] = h
		a.heldKill[h.IP] = 0
		a.heldDirty = true
	}
	a.mu.Unlock()
	if err := a.saveHeld(); err != nil {
		return nil, err
	}
	return held, nil
}

// heldKey is the interface a device is on: the one OPNsense names, or else by its address.
func (a *App) heldKey(l Lease) string {
	a.mu.RLock()
	for k, n := range a.ifkeys {
		if n != "" && strings.EqualFold(n, l.Iface) {
			a.mu.RUnlock()
			return k
		}
	}
	a.mu.RUnlock()
	return a.ifaceKeyOf(l.IP)
}

// neverHeld: the firewall itself, your DNS servers, and what you listed.
func (a *App) neverHeld(q Quarantine, mac, ip string) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.fwIPs[ip] || a.isDNS(ip) || neverListed(q, mac, ip)
}

// isDNS: a DNS server of yours, set in fwdash or handed out by DHCP. Caller holds a.mu.
func (a *App) isDNS(ip string) bool {
	return a.dnsServers[ip] || slices.ContainsFunc(a.subnetDNS, func(s subnetDNS) bool { return s.dns[ip] })
}

func neverListed(q Quarantine, mac, ip string) bool {
	p := net.ParseIP(ip)
	for _, x := range q.Never {
		if x == mac || x == ip {
			return true
		}
		if _, n, err := net.ParseCIDR(x); err == nil && p != nil && n.Contains(p) {
			return true
		}
	}
	return false
}

// sameMachine: some servers and containers make up a new MAC address at every start. One
// with a fixed address, where a known machine with a made-up MAC and the same name was, and
// is no more, is that machine. An address is only sure to be fixed when fwdash sees the DHCP
// leases of that network: otherwise it can be the next phone that got it.
func (a *App) sameMachine(l Lease, known map[string]Device, leases []Lease, present map[string]bool) string {
	if !l.static || !localMAC(l.MAC) || !slices.ContainsFunc(leases, func(x Lease) bool { return !x.static && x.Iface == l.Iface }) {
		return ""
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	found := ""
	for m, d := range known { // of several, the one that was here first
		if d.IP != l.IP {
			continue
		}
		if _, waiting := a.more.Held[m]; waiting || present[m] {
			return ""
		}
		if localMAC(m) && d.Name == l.Hostname && (found == "" || d.FirstSeen < known[found].FirstSeen || d.FirstSeen == known[found].FirstSeen && m < found) {
			found = m
		}
	}
	return found
}

// keepKnown stores a known machine that came back with another made-up MAC address as the
// device it was, so it is not new, and still watched when you watch it.
func (a *App) keepKnown(known map[string]Device, leases []Lease, present map[string]bool, now time.Time) {
	moved := false
	for _, l := range leases {
		if _, ok := known[l.MAC]; ok {
			continue
		}
		old := a.sameMachine(l, known, leases, present)
		if old == "" {
			continue
		}
		if err := a.st.AddDevice(l, known[old].FirstSeen, now.UnixMilli()); err != nil {
			log.Printf("devices: %v", err)
			continue
		}
		log.Printf("devices: %s is %s with another MAC address, %s", l.IP, old, l.MAC)
		a.mu.Lock()
		for m, d := range known { // the watch can be on any of those it had
			if d.IP == l.IP && localMAC(m) && d.Name == l.Hostname && a.more.Watch[m] {
				delete(a.more.Watch, m)
				a.more.Watch[l.MAC], moved = true, true
				if a.watch.alerted[m] { // "is offline" was sent: say that it is back
					a.watch.alerted[l.MAC] = true
				}
				delete(a.watch.gone, m)
				delete(a.watch.alerted, m)
			}
		}
		a.mu.Unlock()
	}
	if moved {
		if err := a.saveWatch(); err != nil {
			log.Printf("devices: %v", err)
		}
	}
}

// heldAddrs gives, for each device that waits, the addresses it has now and those it had,
// until another device has them.
func heldAddrs(held map[string]Held, leases []Lease, arp []ArpEntry) map[string][]string {
	now, owner := map[string][]string{}, map[string]string{}
	add := func(mac, ip string) {
		if !slices.Contains(now[mac], ip) {
			now[mac] = append(now[mac], ip)
		}
		if owner[ip] == "" {
			owner[ip] = mac
		}
	}
	// whose is an address? First a known device with a lease: a Wi-Fi extender can answer for
	// it. Then who really uses it.
	for _, l := range leases {
		if _, waits := held[l.MAC]; !waits && !l.static {
			add(l.MAC, l.IP)
		}
	}
	for _, e := range arp {
		add(e.MAC, e.IP)
	}
	for _, l := range leases {
		add(l.MAC, l.IP)
	}
	out := map[string][]string{}
	for mac, h := range held {
		keep := []string{}
		for _, ip := range append(slices.Clone(h.IPs), now[mac]...) {
			if o := owner[ip]; o != "" && o != mac {
				if _, too := held[o]; !too {
					continue
				}
			}
			if !slices.Contains(keep, ip) {
				keep = append(keep, ip)
			}
		}
		sort.Strings(keep)
		out[mac] = keep
	}
	return out
}

// syncHeld keeps the alias on OPNsense right: a device that waits can get another address.
func (a *App) syncHeld(ctx context.Context, leases []Lease, arp []ArpEntry) error {
	aliasMu.Lock()
	defer aliasMu.Unlock()
	a.mu.Lock()
	addrs := heldAddrs(a.more.Held, leases, arp)
	next := map[string]Held{}
	for mac, h := range a.more.Held {
		if i := slices.IndexFunc(addrs[mac], func(ip string) bool { return a.isDNS(ip) || neverListed(a.quar, mac, ip) }); i >= 0 {
			log.Printf("new devices: %s has %s now, which is never held back", mac, addrs[mac][i])
			a.heldDirty = true
			continue
		}
		ips := slices.DeleteFunc(addrs[mac], func(ip string) bool { return a.fwIPs[ip] })
		if !slices.Equal(ips, h.IPs) {
			for _, ip := range ips {
				if !slices.Contains(h.IPs, ip) {
					a.heldKill[ip] = 0
				}
			}
			h.IPs, a.heldDirty = ips, true
			if len(ips) > 0 && !slices.Contains(ips, h.IP) {
				h.IP = ips[0]
			}
		}
		next[mac] = h
	}
	a.more.Held = next
	dirty := a.heldDirty
	a.mu.Unlock()
	if !dirty {
		a.closeHeld(ctx) // what did not work last time
		return nil
	}
	if err := a.saveHeld(); err != nil {
		return err
	}
	return laterErr(a.writeHeld(ctx))
}

// writeHeld puts the devices that wait in the alias and closes their open connections.
// What fails is tried again at the next look. Caller holds aliasMu.
func (a *App) writeHeld(ctx context.Context) error {
	err := a.syncPauseAlias(ctx)
	a.mu.Lock()
	if errors.Is(err, errNoPause) && len(a.more.Held) == 0 {
		err = nil // no alias, and nobody to put in it
	}
	a.heldDirty = err != nil
	was := a.heldErr
	a.heldErr = ""
	if err != nil {
		a.heldErr = err.Error()
	}
	a.mu.Unlock()
	a.sendMore("held")
	if err != nil {
		if was != err.Error() { // it is tried again every 15 seconds: tell it once
			log.Printf("new devices: OPNsense could not be updated: %v", err)
		}
		return err
	}
	a.closeHeld(ctx)
	return nil
}

func laterErr(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("OPNsense could not be updated yet: %w. fwdash keeps trying", err)
}

// closeHeld closes the open connections of the addresses that were just held back.
func (a *App) closeHeld(ctx context.Context) {
	a.mu.RLock()
	list := map[string]int{}
	for ip, tries := range a.heldKill {
		list[ip] = -1 // approved meanwhile
		for _, h := range a.more.Held {
			if slices.Contains(h.IPs, ip) {
				list[ip] = tries
			}
		}
	}
	a.mu.RUnlock()
	for ip, tries := range list {
		if tries >= 0 {
			err := a.opn.Post(ctx, "/api/diagnostics/firewall/kill_states", map[string]string{"filter": ip}, nil)
			if err != nil && tries < 20 {
				if tries == 0 {
					log.Printf("new devices: the open connections of %s could not be closed, fwdash tries again: %v", ip, err)
				}
				a.mu.Lock()
				a.heldKill[ip] = tries + 1
				a.mu.Unlock()
				continue
			}
			log.Printf("new devices: %s is held back until it is approved", ip)
		}
		a.mu.Lock()
		delete(a.heldKill, ip)
		a.mu.Unlock()
	}
}

// heldRule tells when the rule on OPNsense does not hold back devices on these networks.
func heldRule(ps pauseSetup, keys []string) error {
	for _, k := range keys {
		if !slices.Contains(ps.Covers, k) && !slices.Contains(ps.Covers, "") { // "" = every interface
			return fmt.Errorf("the rule “%s” on OPNsense is gone, is switched off, or does not cover every network you chose", pauseRuleDesc)
		}
	}
	return nil
}

// tellHeld sends the notification about a new device.
func (a *App) tellHeld(ctx context.Context, l Lease, held bool, failed error) {
	name := l.Hostname
	if name == "" {
		name = "unknown device"
	}
	who := name + " · " + l.IP + " · " + l.Vendor + " · " + l.MAC
	if !held {
		var acts []Act
		if a.aliasThere(ctx, pauseAlias) {
			acts = []Act{{Kind: "pause", Target: l.MAC, Label: "Pause its internet"}}
		}
		a.notif.Fire("new_device", "dev:"+l.MAC, "New device on "+l.Iface, who, false, acts...)
		return
	}
	text := "It has no internet until you approve it."
	if failed != nil {
		text = "It should have no internet until you approve it, but " + failed.Error() + "."
	}
	a.notif.Fire("quarantine", "held:"+l.MAC, "New device on "+l.Iface+" waits for approval", who+"\n"+text, true, Act{Kind: "approve", Target: l.MAC, Label: "Approve"})
}

// approveDevice gives a device that waits its internet.
func (a *App) approveDevice(ctx context.Context, mac string) error {
	aliasMu.Lock()
	defer aliasMu.Unlock()
	a.mu.Lock()
	h, ok := a.more.Held[mac]
	delete(a.more.Held, mac)
	a.mu.Unlock()
	if !ok {
		return nil // approved already
	}
	err := a.saveHeld()
	if err == nil {
		err = a.writeHeld(ctx)
	}
	if err != nil {
		a.mu.Lock()
		a.more.Held[mac] = h
		a.mu.Unlock()
		a.saveHeld()
		a.sendMore("held")
		return err
	}
	log.Printf("new devices: %s (%s) approved", mac, h.IP)
	return nil
}

// ---------- the API ----------

type heldNet struct {
	Key     string `json:"key"`
	Name    string `json:"name"`
	Covered bool   `json:"covered"` // by the rule of "Pause internet"
}

// heldNets lists your own networks, and whether the pause rule works there.
func (a *App) heldNets(ps pauseSetup) []heldNet {
	covers := ps.Covers
	if !ps.Rule {
		covers = ps.Ifaces // the rule still has to be made: it will be for these
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := []heldNet{}
	for key, dev := range a.ifdevs {
		if key == "wan" || strings.HasPrefix(dev, "wg") || strings.HasPrefix(dev, "ovpn") || strings.HasPrefix(dev, "lo") {
			continue // no devices with a MAC address there
		}
		for _, n := range a.ifnets {
			if n.device == dev && isPrivate(n.net.IP) {
				name := a.ifkeys[key]
				if name == "" {
					name = key
				}
				out = append(out, heldNet{key, name, slices.Contains(covers, key) || slices.Contains(covers, "")})
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (a *App) handleQuarantine(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	ps, err := a.pauseStatus(ctx)
	if err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	nets := a.heldNets(ps)
	if r.Method == "POST" {
		var q Quarantine
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&q); err != nil {
			jsonErr(w, 400, "bad request")
			return
		}
		if q, err = cleanQuarantine(q, nets); err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
		if q.On && !ps.Ready {
			jsonErr(w, 409, "setup needed: this uses the alias and the rule of Pause internet")
			return
		}
		if err := a.setQuarantine(ctx, q); err != nil {
			jsonErr(w, 502, err.Error())
			return
		}
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	bad := a.heldErr
	if bad != "" {
		bad = "OPNsense could not be updated: " + bad + ". fwdash keeps trying"
	} else if err := heldRule(ps, a.quar.Nets); a.quar.On && err != nil {
		bad = "New devices still have internet: " + err.Error()
	}
	writeJSON(w, map[string]any{"on": a.quar.On, "sel": append([]string{}, a.quar.Nets...), "never": append([]string{}, a.quar.Never...), "nets": nets, "ready": ps.Ready, "error": bad})
}

func cleanQuarantine(q Quarantine, nets []heldNet) (Quarantine, error) {
	out := Quarantine{On: q.On, Nets: []string{}, Never: []string{}}
	for _, k := range q.Nets {
		i := slices.IndexFunc(nets, func(n heldNet) bool { return n.Key == k })
		if i < 0 {
			continue // a network that is gone
		}
		if q.On && !nets[i].Covered {
			return q, fmt.Errorf("the rule “%s” on OPNsense does not cover %s: add that interface to the rule first", pauseRuleDesc, nets[i].Name)
		}
		if !slices.Contains(out.Nets, k) {
			out.Nets = append(out.Nets, k)
		}
	}
	if q.On && len(out.Nets) == 0 {
		return q, fmt.Errorf("choose at least one network")
	}
	if len(q.Never) > 200 {
		return q, fmt.Errorf("too many exceptions")
	}
	for _, x := range q.Never {
		x = strings.ToLower(strings.TrimSpace(x))
		if ip := net.ParseIP(x); ip != nil {
			x = ip.String()
		} else if _, n, err := net.ParseCIDR(x); err == nil {
			x = n.String()
		} else if m, err := net.ParseMAC(x); err == nil && len(m) == 6 {
			x = m.String()
		} else {
			return q, fmt.Errorf("%q is not an address, a network or a MAC address", x)
		}
		if !slices.Contains(out.Never, x) {
			out.Never = append(out.Never, x)
		}
	}
	return out, nil
}

// setQuarantine saves the setting and lets go of the devices it no longer holds back.
func (a *App) setQuarantine(ctx context.Context, q Quarantine) error {
	b, _ := json.Marshal(q)
	aliasMu.Lock()
	defer aliasMu.Unlock()
	if err := a.st.SetSetting("quarantine", string(b)); err != nil {
		return fmt.Errorf("not saved: %w", err)
	}
	a.mu.Lock()
	a.quar = q
	freed := false
	for mac, h := range a.more.Held {
		if !q.On || !slices.Contains(q.Nets, h.Key) || neverListed(q, mac, h.IP) || slices.ContainsFunc(h.IPs, func(ip string) bool { return neverListed(q, mac, ip) }) {
			delete(a.more.Held, mac)
			freed, a.heldDirty = true, true
		}
	}
	a.mu.Unlock()
	if !freed {
		return nil
	}
	err := a.saveHeld()
	if err == nil {
		err = a.writeHeld(ctx)
	}
	if err != nil {
		return fmt.Errorf("saved, but %w", laterErr(err))
	}
	return nil
}

func (a *App) handleApprove(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		MAC string `json:"mac"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil || !macRe.MatchString(strings.ToLower(req.MAC)) {
		jsonErr(w, 400, "give a MAC address")
		return
	}
	// finish what was started, also when the page is closed
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
	defer cancel()
	if err := a.approveDevice(ctx, strings.ToLower(req.MAC)); err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
