package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	fwRing      = 1000
	alertRing   = 200
	trafRing    = 450 // 15 min at 2 s
	clientRing  = 150 // ~15 min at ~6 s
	countryMins = 15
)

type TrafficSample struct {
	TS  int64 `json:"ts"`
	In  int64 `json:"in"`  // bits/s
	Out int64 `json:"out"` // bits/s
}

type ClientSample struct {
	TS   int64            `json:"ts"`
	Down map[string]int64 `json:"down"`
	Up   map[string]int64 `json:"up"`
}

type Health struct {
	Version  string    `json:"version"`
	Uptime   string    `json:"uptime"`
	Load     string    `json:"load"`
	CPU      int       `json:"cpu"`
	MemPct   float64   `json:"memPct"`
	States   int64     `json:"states"`
	Gateways []Gateway `json:"gateways"`
	Updated  int64     `json:"updated"`
}

type countryMinute struct {
	ts     int64
	bytes  map[string]int64
	blocks map[string]int64
}

type App struct {
	dataDir string
	linkMu  sync.Mutex
	links   map[string]*linkState
	opn     *OPN
	geo     *Geo
	st      *Store
	hub     *Hub
	notif   *Notifier

	mu          sync.RWMutex
	ifnames     map[string]string // device -> description (vlan0.20 -> WAN)
	ifnets      []ifNet           // the firewall's own subnets, per interface
	ifkeys      map[string]string // config key -> description (wan -> WAN)
	fwIPs       map[string]bool   // the firewall's own addresses
	fw          []FwEvent
	pendingFw   []FwEvent
	digests     map[string]bool
	digestQ     []string
	alerts      []Alert
	sevCache    map[int][2]string
	secBlock    [60]int64
	secPass     [60]int64
	secStamp    [60]int64
	traffic     map[string][]TrafficSample
	trafMin     map[string][2]int64
	trafPrev    float64
	talkers     []Talker
	clientSer   []ClientSample
	clientMin   map[string][2]int64
	countries   []countryMinute // last countryMins minutes, newest last
	countryBps  map[string]int64
	blocked     Blocked
	health      Health
	wg          []WGPeer
	leases      []Lease
	devices     map[string]Device
	names       map[string]string // ip -> device name (DHCP)
	rdns        map[string]string // ip -> reverse DNS name (LAN hosts without lease)
	rdnsTried   map[string]int64
	custom      map[string]string // ip -> name set by the user
	present     map[string]bool   // MACs in the ARP table now
	streams     map[string]bool
	minuteTS    int64
	hosts       *hostCache
	domains     *domainMap
	beh         *behaviour // connection habits per device (behaviour.go)
	ag          *OPN       // AdGuard Home on the firewall, optional (adguard.go)
	crowdsec    CrowdSec
	zen         Zenarmor
	watch       watchState
	schedDirty  bool // the pause alias must be rewritten for schedules
	more        More
	ifSnaps     []ifSnap
	rules       []RuleUse
	firmware    Firmware
	configs     []ConfigChange
	muted       map[int]string
	gwMin       map[string]*gwAcc
	peerMin     map[string]*peerAcc
	clientCC    map[string]map[string]bool
	clientSince map[string]int64
	blockAvg    float64 // blocks/min moving average
}

func NewApp(opn *OPN, geo *Geo, st *Store, hub *Hub) *App {
	a := &App{
		opn: opn, geo: geo, st: st, hub: hub,
		ifnames: map[string]string{}, ifkeys: map[string]string{}, fwIPs: map[string]bool{},
		digests: map[string]bool{}, sevCache: map[int][2]string{},
		traffic: map[string][]TrafficSample{}, trafMin: map[string][2]int64{},
		clientMin: map[string][2]int64{}, countryBps: map[string]int64{},
		devices: map[string]Device{}, names: map[string]string{}, rdns: map[string]string{}, rdnsTried: map[string]int64{}, custom: map[string]string{}, present: map[string]bool{}, streams: map[string]bool{},
		minuteTS: time.Now().Truncate(time.Minute).UnixMilli(),
		hosts:    newHostCache(), domains: newDomainMap(), muted: map[int]string{}, gwMin: map[string]*gwAcc{}, peerMin: map[string]*peerAcc{},
		clientCC: map[string]map[string]bool{}, clientSince: map[string]int64{},
	}
	a.countries = []countryMinute{{ts: a.minuteTS, bytes: map[string]int64{}, blocks: map[string]int64{}}}
	return a
}

func (a *App) Start(ctx context.Context) {
	a.loadCustomNames()
	a.loadBehaviour()
	go a.every(ctx, "connections", time.Minute, a.pollStates)
	if a.ag != nil {
		go a.every(ctx, "adguard queries", 20*time.Second, a.pollAdGuard)
	}
	go a.every(ctx, "dns history purge", time.Hour, func(context.Context) error { a.purgeDNS(); return nil })
	// refill the live view from history so a restart does not start empty
	a.fw = a.st.RecentFw(fwRing)
	a.alerts = a.queryAlerts(ctx, `ORDER BY ts DESC LIMIT ?`, alertRing)
	a.loadInterfaces(ctx)
	go a.every(ctx, "interfaces", 10*time.Minute, a.loadInterfaces)
	go a.opn.StreamForever(ctx, "firewall log", "/api/diagnostics/firewall/stream_log", 5*time.Minute, a.onFw, a.streamState("firewall"))
	go a.opn.StreamForever(ctx, "traffic", "/api/diagnostics/traffic/stream/2", time.Minute, a.onTraffic, a.streamState("traffic"))
	go a.opn.StreamForever(ctx, "cpu", "/api/diagnostics/cpu_usage/stream", time.Minute, a.onCPU, a.streamState("cpu"))
	go a.every(ctx, "alerts", 5*time.Second, a.pollAlerts)
	go a.loopTop(ctx)
	go a.every(ctx, "health", 10*time.Second, a.pollHealth)
	go a.every(ctx, "wireguard", 30*time.Second, a.pollWG)
	go a.every(ctx, "devices", time.Minute, a.pollDevices)
	go a.every(ctx, "blocked", 5*time.Minute, a.pollBlocked)
	go a.every(ctx, "zenarmor", time.Minute, a.pollZenarmor)
	go a.ticker(ctx)
	a.startExtras(ctx)
	go a.watchLinks(ctx)
	a.startMore(ctx)
}

func (a *App) every(ctx context.Context, name string, d time.Duration, fn func(context.Context) error) {
	for {
		err := fn(ctx)
		if err != nil && ctx.Err() == nil {
			log.Printf("%s: %v", name, err)
		}
		if link, ok := linkPollers[name]; ok && ctx.Err() == nil {
			a.linkResult(link, err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(d):
		}
	}
}

func (a *App) streamState(name string) func(bool) {
	return func(up bool) {
		a.mu.Lock()
		a.streams[name] = up
		a.mu.Unlock()
	}
}

// ---------- interfaces ----------

func (a *App) loadInterfaces(ctx context.Context) error {
	var names map[string]string
	if err := a.opn.Get(ctx, "/api/diagnostics/interface/get_interface_names", &names); err != nil {
		return err
	}
	var tr struct {
		Interfaces map[string]struct {
			Device string `json:"device"`
			Name   string `json:"name"`
		} `json:"interfaces"`
	}
	if err := a.opn.Get(ctx, "/api/diagnostics/traffic/interface", &tr); err != nil {
		return err
	}
	keys := map[string]string{}
	for k, v := range tr.Interfaces {
		keys[k] = v.Name
		if _, ok := names[v.Device]; !ok {
			names[v.Device] = v.Name
		}
	}
	var addrs map[string]struct {
		IPv4 []struct {
			IPAddr string `json:"ipaddr"`
			Bits   int    `json:"subnetbits"`
		} `json:"ipv4"`
	}
	fwIPs := map[string]bool{}
	var nets []ifNet
	if a.opn.Get(ctx, "/api/diagnostics/interface/get_interface_config", &addrs) == nil {
		for dev, v := range addrs {
			for _, x := range v.IPv4 {
				fwIPs[x.IPAddr] = true
				if _, n, err := net.ParseCIDR(fmt.Sprintf("%s/%d", x.IPAddr, x.Bits)); err == nil && x.Bits > 0 && dev != "lo0" {
					name := names[dev]
					if name == "" {
						name = dev
					}
					nets = append(nets, ifNet{name: name, device: dev, net: n})
				}
			}
		}
	}
	a.mu.Lock()
	a.ifnames, a.ifkeys = names, keys
	if len(nets) > 0 {
		a.ifnets = nets
	}
	if len(fwIPs) > 0 {
		a.fwIPs = fwIPs
	}
	a.mu.Unlock()
	return nil
}

// ---------- firewall log ----------

func (a *App) onFw(b []byte) {
	a.mu.RLock()
	ifn := a.ifnames
	a.mu.RUnlock()
	ev, ok := ParseFw(b, ifn, time.Now())
	if !ok {
		return
	}
	ev.SrcCC = a.geo.Lookup(ev.Src).CC
	if r := ev.RemoteIP(); r != "" {
		if r == ev.Src {
			ev.CC = ev.SrcCC
		} else {
			ev.CC = a.geo.Lookup(r).CC
		}
		if l, ok := a.geo.Locate(r); ok {
			ev.Lat, ev.Lon = l.Lat, l.Lon
		}
	} else {
		ev.CC = "LAN"
	}

	a.mu.Lock()
	if ev.Digest != "" {
		if a.digests[ev.Digest] {
			a.mu.Unlock()
			return
		}
		a.digests[ev.Digest] = true
		a.digestQ = append(a.digestQ, ev.Digest)
		if len(a.digestQ) > 5000 {
			delete(a.digests, a.digestQ[0])
			a.digestQ = a.digestQ[1:]
		}
	}
	a.fw = append(a.fw, ev)
	if len(a.fw) > fwRing {
		a.fw = a.fw[len(a.fw)-fwRing:]
	}
	a.pendingFw = append(a.pendingFw, ev)
	sec := time.Now().Unix()
	i := sec % 60
	if a.secStamp[i] != sec {
		a.secStamp[i], a.secBlock[i], a.secPass[i] = sec, 0, 0
	}
	if ev.Action == "block" {
		a.secBlock[i]++
		if ev.CC != "LAN" && ev.CC != "" {
			a.countries[len(a.countries)-1].blocks[ev.CC]++
		}
	} else {
		a.secPass[i]++
	}
	a.mu.Unlock()
	a.st.AddFw(ev)
	a.matchCustomFw(ev)
}

func (a *App) perMinute() (blocks, passes int64) {
	now := time.Now().Unix()
	for i := 0; i < 60; i++ {
		if now-a.secStamp[i] < 60 {
			blocks += a.secBlock[i]
			passes += a.secPass[i]
		}
	}
	return
}

// ---------- Suricata ----------

func (a *App) pollAlerts(ctx context.Context) error {
	var raw json.RawMessage
	if err := a.opn.Post(ctx, "/api/ids/service/query_alerts", map[string]any{"rowCount": 200, "current": 1, "searchPhrase": "", "fileid": ""}, &raw); err != nil {
		return err
	}
	a.mu.RLock()
	ifn := a.ifnames
	a.mu.RUnlock()
	list, err := ParseAlerts(raw, ifn)
	if err != nil {
		return err
	}
	var fresh []Alert
	for _, al := range list {
		al.Sev, al.Class = a.ruleSev(ctx, al.SID)
		remote := al.Src
		if ip := net.ParseIP(al.Src); ip != nil && isPrivate(ip) {
			remote = al.Dst
		}
		al.CC = a.geo.Lookup(remote).CC
		if l, ok := a.geo.Locate(remote); ok {
			al.Lat, al.Lon = l.Lat, l.Lon
		}
		if a.st.AddAlert(al) {
			fresh = append(fresh, al)
		}
	}
	if len(fresh) == 0 {
		return nil
	}
	a.mu.Lock()
	first := len(a.alerts) == 0
	a.alerts = append(a.alerts, fresh...)
	if len(a.alerts) > alertRing {
		a.alerts = a.alerts[len(a.alerts)-alertRing:]
	}
	a.mu.Unlock()
	a.hub.Send("alerts", fresh)
	if !first || time.Since(time.UnixMilli(fresh[len(fresh)-1].TS)) < 2*time.Minute {
		for _, al := range fresh {
			if al.Sev == "High" && !a.isMuted(al.SID) && time.Since(time.UnixMilli(al.TS)) < 10*time.Minute {
				title, body := a.describeThreat(al)
				a.notif.Fire("threat_high", "threat:"+al.Src, title, body, true)
			}
		}
	}
	return nil
}

func (a *App) ruleSev(ctx context.Context, sid int) (string, string) {
	a.mu.RLock()
	v, ok := a.sevCache[sid]
	a.mu.RUnlock()
	if ok {
		return v[0], v[1]
	}
	var info struct {
		Sev   string `json:"signature_severity"`
		Class string `json:"classtype"`
	}
	sev, class := "Low", ""
	if err := a.opn.Get(ctx, "/api/ids/settings/get_rule_info/"+itoa(sid), &info); err == nil {
		sev, class = SevFromRule(info.Sev), info.Class
	} else {
		return sev, class // retry next time
	}
	a.mu.Lock()
	a.sevCache[sid] = [2]string{sev, class}
	a.mu.Unlock()
	return sev, class
}

// ---------- traffic ----------

func (a *App) onTraffic(b []byte) {
	var r struct {
		Time       float64 `json:"time"`
		Interfaces map[string]struct {
			In   int64  `json:"inbytes"`
			Out  int64  `json:"outbytes"`
			Name string `json:"name"`
		} `json:"interfaces"`
	}
	if json.Unmarshal(b, &r) != nil || r.Time == 0 {
		return
	}
	a.mu.Lock()
	dt := r.Time - a.trafPrev
	a.trafPrev = r.Time
	if dt <= 0 || dt > 30 {
		a.mu.Unlock()
		return // first sample after (re)connect is a zero baseline
	}
	ts := int64(r.Time * 1000)
	out := map[string]TrafficSample{}
	for _, v := range r.Interfaces {
		s := TrafficSample{TS: ts, In: int64(float64(v.In*8) / dt), Out: int64(float64(v.Out*8) / dt)}
		ring := append(a.traffic[v.Name], s)
		if len(ring) > trafRing {
			ring = ring[len(ring)-trafRing:]
		}
		a.traffic[v.Name] = ring
		m := a.trafMin[v.Name]
		a.trafMin[v.Name] = [2]int64{m[0] + v.In, m[1] + v.Out}
		out[v.Name] = s
	}
	a.mu.Unlock()
	a.hub.Send("traffic", out)
}

func (a *App) onCPU(b []byte) {
	var r struct {
		Total int `json:"total"`
	}
	if json.Unmarshal(b, &r) == nil {
		a.mu.Lock()
		a.health.CPU = r.Total
		a.mu.Unlock()
	}
}

// ---------- top talkers ----------

func (a *App) loopTop(ctx context.Context) {
	last := time.Now()
	for ctx.Err() == nil {
		if err := a.pollTop(ctx, time.Since(last).Seconds()); err != nil && ctx.Err() == nil {
			log.Printf("top talkers: %v", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(15 * time.Second):
			}
		}
		last = time.Now()
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func (a *App) pollTop(ctx context.Context, dt float64) error {
	a.mu.RLock()
	var ifs []string
	descr := map[string]string{}
	for k, v := range a.ifkeys {
		descr[k] = v
		if k != "wan" {
			ifs = append(ifs, k)
		}
	}
	skip := a.fwIPs
	a.mu.RUnlock()
	if len(ifs) == 0 {
		return nil
	}
	sort.Strings(ifs)
	var raw json.RawMessage
	if err := a.opn.Get(ctx, "/api/diagnostics/traffic/top/"+strings.Join(ifs, ","), &raw); err != nil {
		return err
	}
	talkers, err := ParseTop(raw, descr, skip)
	if err != nil {
		return err
	}
	if dt > 60 {
		dt = 60
	}
	now := time.Now().UnixMilli()
	sample := ClientSample{TS: now, Down: map[string]int64{}, Up: map[string]int64{}}
	cbps := map[string]int64{}
	a.mu.Lock()
	for i := range talkers {
		t := &talkers[i]
		t.Name = a.nameOf(t.IP)
		sample.Down[t.IP] += t.Down
		sample.Up[t.IP] += t.Up
		m := a.clientMin[t.IP]
		a.clientMin[t.IP] = [2]int64{m[0] + int64(float64(t.Down)*dt/8), m[1] + int64(float64(t.Up)*dt/8)}
		for j := range t.Peers {
			p := &t.Peers[j]
			if ip := net.ParseIP(p.Addr); ip != nil && !isPrivate(ip) {
				g := a.geo.Lookup(p.Addr)
				p.CC, p.Org = g.CC, g.Org
				p.Domain = a.domains.lookup(t.IP, p.Addr)
				if p.Domain == "" {
					p.Host = a.hosts.get(p.Addr)
				}
				if g.CC != "" {
					cbps[g.CC] += p.Bps
				}
			} else {
				p.CC = "LAN"
			}
		}
	}
	newCC := map[int][]Peer{}
	for i := range talkers {
		if c := a.accPeers(&talkers[i], dt); len(c) > 0 {
			newCC[i] = c
		}
	}
	cm := &a.countries[len(a.countries)-1]
	for cc, bps := range cbps {
		cm.bytes[cc] += int64(float64(bps) * dt / 8)
	}
	a.talkers = talkers
	a.countryBps = cbps
	a.clientSer = append(a.clientSer, sample)
	if len(a.clientSer) > clientRing {
		a.clientSer = a.clientSer[len(a.clientSer)-clientRing:]
	}
	a.mu.Unlock()
	go a.resolveNames(talkers)
	for i, c := range newCC {
		go a.noteNewCountries(talkers[i], c)
	}
	a.hub.Send("clients", map[string]any{"talkers": talkers, "sample": sample})
	a.checkBandwidth(talkers)
	a.matchCustomFlows(talkers)
	return nil
}

// ---------- health / wg / devices / blocked ----------

func (a *App) pollHealth(ctx context.Context) error {
	var gwRaw json.RawMessage
	if err := a.opn.Get(ctx, "/api/routes/gateway/status", &gwRaw); err != nil {
		return err
	}
	gws, _ := ParseGateways(gwRaw)
	a.accGateways(gws)
	var res struct {
		Memory struct {
			Total string `json:"total"`
			Used  int64  `json:"used"`
		} `json:"memory"`
	}
	a.opn.Get(ctx, "/api/diagnostics/system/system_resources", &res)
	var tm struct {
		Uptime string `json:"uptime"`
		Load   string `json:"loadavg"`
	}
	a.opn.Get(ctx, "/api/diagnostics/system/system_time", &tm)
	var pf struct {
		Info struct {
			ST struct {
				Cur struct {
					Total int64 `json:"total"`
				} `json:"current-entries"`
			} `json:"state-table"`
		} `json:"info"`
	}
	a.opn.Get(ctx, "/api/diagnostics/firewall/pf_statistics/info", &pf)

	a.mu.Lock()
	if a.health.Version == "" || time.Now().Minute() == 0 {
		var si struct {
			Versions []string `json:"versions"`
		}
		a.mu.Unlock()
		if a.opn.Get(ctx, "/api/diagnostics/system/system_information", &si) == nil && len(si.Versions) > 0 {
			a.mu.Lock()
			a.health.Version = strings.TrimSuffix(si.Versions[0], "-amd64")
		} else {
			a.mu.Lock()
		}
	}
	a.health.Gateways = gws
	if tot := atoi64(res.Memory.Total); tot > 0 {
		a.health.MemPct = float64(res.Memory.Used) * 100 / float64(tot)
	}
	a.health.Uptime, a.health.Load = tm.Uptime, tm.Load
	a.health.States = pf.Info.ST.Cur.Total
	a.health.Updated = time.Now().UnixMilli()
	h := a.health
	a.mu.Unlock()
	a.hub.Send("health", h)
	a.checkWAN(gws)
	return nil
}

func (a *App) pollWG(ctx context.Context) error {
	var raw json.RawMessage
	if err := a.opn.Get(ctx, "/api/wireguard/service/show", &raw); err != nil {
		return err
	}
	peers, err := ParseWG(raw)
	if err != nil {
		return err
	}
	a.mu.Lock()
	old := a.wg
	a.wg = peers
	a.mu.Unlock()
	a.hub.Send("wg", peers)
	a.checkWG(old, peers)
	return nil
}

func (a *App) pollDevices(ctx context.Context) error {
	var raw json.RawMessage
	if err := a.opn.Get(ctx, "/api/kea/leases4/search", &raw); err != nil {
		return err
	}
	leases, err := ParseKea(raw)
	if err != nil {
		return err
	}
	var arpRaw json.RawMessage
	present := map[string]bool{}
	arpOK := false
	if err := a.opn.Get(ctx, "/api/diagnostics/interface/search_arp", &arpRaw); err == nil {
		if arp, err := ParseArp(arpRaw); err == nil {
			leases, present = MergeArp(leases, arp)
			arpOK = true
		}
	} else {
		log.Printf("arp: %v", err)
	}
	fresh := a.st.UpsertDevices(leases, time.Now().UnixMilli())
	devs := a.st.Devices()
	names := map[string]string{}
	for _, l := range leases {
		if l.Hostname != "" {
			names[l.IP] = l.Hostname
		}
	}
	a.mu.Lock()
	a.leases, a.devices, a.names, a.present = leases, devs, names, present
	a.mu.Unlock()
	a.hub.Send("devices", a.deviceList())
	for _, l := range fresh {
		name := l.Hostname
		if name == "" {
			name = "unknown device"
		}
		a.notif.Fire("new_device", "dev:"+l.MAC, "New device on "+l.Iface, name+" · "+l.IP+" · "+l.Vendor+" · "+l.MAC, false)
	}
	a.checkWatch(arpOK, time.Now())
	return nil
}

type DeviceView struct {
	Device
	Online bool  `json:"online"`
	Down   int64 `json:"down"`
	Up     int64 `json:"up"`
	New    bool  `json:"new"`
}

func (a *App) deviceList() []DeviceView {
	a.mu.RLock()
	defer a.mu.RUnlock()
	rate := map[string][2]int64{}
	for _, t := range a.talkers {
		r := rate[t.IP]
		rate[t.IP] = [2]int64{r[0] + t.Down, r[1] + t.Up}
	}
	now := time.Now()
	var out []DeviceView
	for _, l := range a.leases {
		d := a.devices[l.MAC]
		if d.MAC == "" {
			d = Device{MAC: l.MAC, IP: l.IP, Name: l.Hostname, Vendor: l.Vendor, Iface: l.Iface}
		}
		d.IP = l.IP
		if n := a.custom[l.IP]; n != "" {
			d.Name = n
		}
		r := rate[l.IP]
		out = append(out, DeviceView{Device: d, Online: a.present[l.MAC], Down: r[0], Up: r[1],
			New: d.FirstSeen > 0 && now.Sub(time.UnixMilli(d.FirstSeen)) < 24*time.Hour})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].New != out[j].New {
			return out[i].New
		}
		ri, rj := out[i].Down+out[i].Up, out[j].Down+out[j].Up
		if ri != rj {
			return ri > rj
		}
		return out[i].Name < out[j].Name
	})
	return out
}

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
	b.Updated = time.Now().UnixMilli()
	a.mu.Lock()
	a.blocked = b
	a.mu.Unlock()
	a.hub.Send("blocked", b)
	return nil
}

// ---------- ticker: batches, KPIs, minute rollups ----------

type KPI struct {
	BlocksMin int64           `json:"blocksMin"`
	PassesMin int64           `json:"passesMin"`
	Threats1h int             `json:"threats1h"` // medium + high
	Low1h     int             `json:"low1h"`
	High1h    int             `json:"high1h"`
	WanIn     int64           `json:"wanIn"`
	WanOut    int64           `json:"wanOut"`
	BlockAvg  int64           `json:"blockAvg"`
	Streams   map[string]bool `json:"streams"`
}

func (a *App) kpi() KPI {
	b, p := a.perMinute()
	k := KPI{BlocksMin: b, PassesMin: p, BlockAvg: int64(a.blockAvg)}
	cut := time.Now().Add(-time.Hour).UnixMilli()
	for _, al := range a.alerts {
		if _, m := a.muted[al.SID]; m {
			continue
		}
		if al.TS >= cut {
			switch al.Sev {
			case "High":
				k.High1h++
				k.Threats1h++
			case "Med":
				k.Threats1h++
			default:
				k.Low1h++
			}
		}
	}
	if w := a.traffic["WAN"]; len(w) > 0 {
		// smooth over the last 3 samples
		n := 0
		for i := len(w) - 1; i >= 0 && n < 3; i-- {
			k.WanIn += w[i].In
			k.WanOut += w[i].Out
			n++
		}
		k.WanIn /= int64(n)
		k.WanOut /= int64(n)
	}
	return k
}

func (a *App) ticker(ctx context.Context) {
	fast := time.NewTicker(500 * time.Millisecond)
	slow := time.NewTicker(2 * time.Second)
	defer fast.Stop()
	defer slow.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-fast.C:
			a.mu.Lock()
			p := a.pendingFw
			a.pendingFw = nil
			a.mu.Unlock()
			if len(p) > 0 {
				a.hub.Send("fw", p)
			}
		case <-slow.C:
			a.mu.Lock()
			k := a.kpi()
			k.Streams = map[string]bool{}
			for n, up := range a.streams {
				k.Streams[n] = up
			}
			a.mu.Unlock()
			a.hub.Send("kpi", k)
			a.minuteRollup()
		}
	}
}

func (a *App) minuteRollup() {
	m := time.Now().Truncate(time.Minute).UnixMilli()
	a.mu.Lock()
	if m == a.minuteTS {
		a.mu.Unlock()
		return
	}
	ts := a.minuteTS
	a.minuteTS = m
	traf, clients := a.trafMin, a.clientMin
	a.trafMin, a.clientMin = map[string][2]int64{}, map[string][2]int64{}
	cur := a.countries[len(a.countries)-1]
	a.countries = append(a.countries, countryMinute{ts: m, bytes: map[string]int64{}, blocks: map[string]int64{}})
	if len(a.countries) > countryMins+1 {
		a.countries = a.countries[len(a.countries)-countryMins-1:]
	}
	var blocks int64
	for _, n := range cur.blocks {
		blocks += n
	}
	prevAvg := a.blockAvg
	if a.blockAvg == 0 {
		a.blockAvg = float64(blocks)
	} else {
		a.blockAvg = a.blockAvg*0.95 + float64(blocks)*0.05
	}
	a.mu.Unlock()
	a.st.AddMinute(ts, traf, clients, cur.bytes)
	a.flushExtras(ts)
	geo := a.geoSnapshot()
	a.hub.Send("geo", geo)
	a.checkBlockSpike(blocks, prevAvg)
}

type CountryStat struct {
	CC     string `json:"cc"`
	Bytes  int64  `json:"bytes"`
	Blocks int64  `json:"blocks"`
	Bps    int64  `json:"bps"`
}

// geoSnapshot sums the last 15 minutes per country.
func (a *App) geoSnapshot() []CountryStat {
	a.mu.RLock()
	defer a.mu.RUnlock()
	acc := map[string]*CountryStat{}
	get := func(cc string) *CountryStat {
		if acc[cc] == nil {
			acc[cc] = &CountryStat{CC: cc}
		}
		return acc[cc]
	}
	for _, m := range a.countries {
		for cc, b := range m.bytes {
			get(cc).Bytes += b
		}
		for cc, n := range m.blocks {
			get(cc).Blocks += n
		}
	}
	for cc, bps := range a.countryBps {
		get(cc).Bps = bps
	}
	out := make([]CountryStat, 0, len(acc))
	for _, v := range acc {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Bytes > out[j].Bytes })
	return out
}

// SnapshotJSON is everything the page needs on first load. It is encoded while
// the read lock is held: some maps in it are changed in place by handlers, and
// encoding them after unlocking can crash the program (concurrent map access).
func (a *App) SnapshotJSON() ([]byte, error) {
	geo := a.geoSnapshot()
	bypass := a.dnsBypassList("")
	devs := a.deviceList()
	a.mu.RLock()
	defer a.mu.RUnlock()
	traffic := map[string][]TrafficSample{}
	for k, v := range a.traffic {
		traffic[k] = append([]TrafficSample(nil), v...)
	}
	streams := map[string]bool{}
	for k, v := range a.streams {
		streams[k] = v
	}
	return json.Marshal(map[string]any{
		"fw":         append([]FwEvent(nil), a.fw...),
		"alerts":     append([]Alert(nil), a.alerts...),
		"kpi":        a.kpi(),
		"traffic":    traffic,
		"talkers":    a.talkers,
		"clientSer":  a.clientSer,
		"geo":        geo,
		"blocked":    a.blocked,
		"health":     a.health,
		"wg":         a.wg,
		"devices":    devs,
		"names":      a.allNames(),
		"streams":    streams,
		"opnsense":   a.opn.base,
		"more":       a.more,
		"crowdsec":   a.crowdsec,
		"zenarmor":   a.zen,
		"rules":      a.rules,
		"firmware":   a.firmware,
		"configs":    a.configs,
		"muted":      a.muted,
		"fwIPs":      a.fwIPs,
		"dnsClients": a.domains.usingUnbound(),
		"dnsBypass":  bypass,
	})
}

// nameOf must be called with a.mu held.
func (a *App) nameOf(ip string) string {
	if n := a.custom[ip]; n != "" {
		return n
	}
	if n := a.names[ip]; n != "" {
		return n
	}
	return a.rdns[ip]
}

func (a *App) allNames() map[string]string {
	out := map[string]string{}
	for ip := range a.fwIPs {
		out[ip] = "OPNsense (this firewall)"
	}
	for k, v := range a.rdns {
		out[k] = v
	}
	for k, v := range a.names {
		out[k] = v
	}
	for k, v := range a.custom {
		out[k] = v
	}
	return out
}

// resolveNames looks up PTR records for LAN hosts that have no DHCP name.
func (a *App) resolveNames(talkers []Talker) {
	now := time.Now().Unix()
	var todo []string
	a.mu.Lock()
	for _, t := range talkers {
		if a.names[t.IP] == "" && a.custom[t.IP] == "" && now-a.rdnsTried[t.IP] > 3600 {
			a.rdnsTried[t.IP] = now
			todo = append(todo, t.IP)
		}
	}
	a.mu.Unlock()
	for _, ip := range todo {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		names, err := net.DefaultResolver.LookupAddr(ctx, ip)
		cancel()
		if err != nil || len(names) == 0 {
			continue
		}
		n := strings.TrimSuffix(names[0], ".")
		if i := strings.IndexByte(n, 46); i > 0 && (strings.HasSuffix(n, ".home.arpa") || strings.HasSuffix(n, ".lan") || strings.HasSuffix(n, ".local")) {
			n = n[:i]
		}
		a.mu.Lock()
		a.rdns[ip] = n
		a.mu.Unlock()
	}
}

// SetName stores a user-chosen name for an IP ("" removes it).
func (a *App) SetName(ip, name string) error {
	a.mu.Lock()
	if name == "" {
		delete(a.custom, ip)
	} else {
		a.custom[ip] = name
	}
	b, _ := json.Marshal(a.custom)
	a.mu.Unlock()
	if err := a.st.SetSetting("names", string(b)); err != nil {
		return err
	}
	a.mu.RLock()
	names := a.allNames()
	a.mu.RUnlock()
	a.hub.Send("names", names)
	a.hub.Send("devices", a.deviceList())
	return nil
}

func (a *App) loadCustomNames() {
	if v := a.st.Setting("names"); v != "" {
		m := map[string]string{}
		if json.Unmarshal([]byte(v), &m) == nil {
			a.mu.Lock()
			a.custom = m
			a.mu.Unlock()
		}
	}
}
