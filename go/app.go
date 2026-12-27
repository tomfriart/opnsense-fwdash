package main

// The App: its shared state, starting every poller, and the helpers that
// run them and report stream status.

import (
	"context"
	"log"
	"net"
	"net/http"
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
	// the part to and from the internet (the WAN view of the chart)
	NetDown map[string]int64 `json:"netDown,omitempty"`
	NetUp   map[string]int64 `json:"netUp,omitempty"`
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
	auth       *auth          // the password of fwdash (auth.go)
	certs      *certStore     // of the page itself; nil = plain http
	changes    changeList     // what waits to be applied on OPNsense (changes.go)
	dataDir    string         // DATA_DIR, for the daily database copy
	backupKeep int            // BACKUP_KEEP: daily copies kept, 0 = none
	threats1h  map[string]int // last-hour counts per severity, from the database (threats.go)
	snapFails  int            // config copies that failed in a row (pollConfig)
	linkMu     sync.Mutex
	links      map[string]*linkState
	wanLinks   map[string]*wanLink // internet links that have worked (wanwatch.go); only the health poll uses it
	opn        *OPN
	geo        *Geo
	st         *Store
	hub        *Hub
	notif      *Notifier

	mu          sync.RWMutex
	ifnames     map[string]string   // device -> description (vlan0.20 -> WAN)
	ifnets      []ifNet             // the firewall's own subnets, per interface
	ifkeys      map[string]string   // config key -> description (wan -> WAN)
	vlanKids    map[string][]string // interface key -> keys of the VLANs on its port
	ifdevs      map[string]string   // interface key -> device (wan -> vlan0.20)
	fwIPs       map[string]bool     // the firewall's own addresses
	fw          []FwEvent
	pendingFw   []FwEvent
	digests     map[string]bool
	digestQ     []string
	alerts      []Alert
	sevCache    map[int][2]string
	secBlock    [60]int64
	minBlocks   int64 // blocks in the current minute, for the usual rate
	startMin    int64 // the minute fwdash started: only partly seen
	secPass     [60]int64
	secStamp    [60]int64
	traffic     map[string][]TrafficSample
	trafMin     map[string][2]int64
	trafPrev    float64
	talkers     []Talker
	clientSer   []ClientSample
	clientMin   map[string][2]int64
	clientNet   map[string][2]int64 // the internet part of clientMin: monthly data use
	counts      []CountPoint        // blocked and allowed per minute, last 15 minutes (counts.go)
	countries   []countryMinute     // last countryMins minutes, newest last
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
	apiWhy      string // why the OPNsense API does not answer now, "" = it does
	apiSince    int64  // ms, since when it does not
	minuteTS    int64
	hosts       *hostCache
	domains     *domainMap
	beh         *behaviour      // connection habits per device (behaviour.go)
	ags         []*agServer     // AdGuard Home servers, optional, up to three (adguard.go)
	sink        *sinkCfg        // the sinkhole's fake server, nil when SINK is not set (sink.go)
	ctx         context.Context // the app's lifetime, set by Start
	sinkDirty   map[string]bool // devices whose OPNsense objects still need a sync; guarded by aliasMu
	dnsServers  map[string]bool // AdGuard servers in the settings: they ask upstream DNS themselves (dnsknown.go)
	subnetDNS   []subnetDNS     // per subnet, the resolvers DHCP hands out
	crowdsec    CrowdSec
	zen         Zenarmor
	watch       watchState
	schedDirty  bool // the pause alias must be rewritten for schedules
	quar        Quarantine
	heldDirty   bool           // the pause alias must be rewritten for the devices that wait (quarantine.go)
	heldErr     string         // why that did not work, "" = it did
	heldKill    map[string]int // addresses whose open connections must still be closed -> times tried
	rep         repState
	devMu       sync.Mutex
	devAt       time.Time            // the last look at the devices; guarded by devMu
	devRun      sync.Mutex           // one look at a time
	there       map[string]aliasSeen // aliases that were looked up for a button (acts.go)
	more        More
	ifSnaps     []ifSnap
	rules       []RuleUse
	firmware    Firmware
	audit       Audit
	selfAudit   SelfAudit    // known vulnerabilities in fwdash itself (selfvuln.go)
	selfHTTP    *http.Client // for OSV.dev
	selfAPI     string
	auditAt     time.Time
	auditVer    string        // OPNsense version the audit was made on
	proxies     []*net.IPNet  // TRUSTED_PROXIES: may name the real sender (X-Forwarded-For)
	fwKick      chan struct{} // runs the firmware check now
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
		digests: map[string]bool{}, sevCache: map[int][2]string{}, fwKick: make(chan struct{}, 1),
		traffic: map[string][]TrafficSample{}, trafMin: map[string][2]int64{},
		clientMin: map[string][2]int64{}, clientNet: map[string][2]int64{}, countryBps: map[string]int64{},
		devices: map[string]Device{}, names: map[string]string{}, rdns: map[string]string{}, rdnsTried: map[string]int64{}, custom: map[string]string{}, present: map[string]bool{}, streams: map[string]bool{},
		minuteTS: time.Now().Truncate(time.Minute).UnixMilli(),
		startMin: time.Now().Truncate(time.Minute).UnixMilli(),
		hosts:    newHostCache(), domains: newDomainMap(), muted: map[int]string{}, gwMin: map[string]*gwAcc{}, peerMin: map[string]*peerAcc{},
		clientCC: map[string]map[string]bool{}, clientSince: map[string]int64{},
		rep:       repState{left: -1, limit: -1},
		selfAudit: SelfAudit{Vulns: []SelfVuln{}}, selfHTTP: &http.Client{Timeout: time.Minute}, selfAPI: osvAPI,
	}
	a.countries = []countryMinute{{ts: a.minuteTS, bytes: map[string]int64{}, blocks: map[string]int64{}}}
	return a
}

func (a *App) Start(ctx context.Context) {
	a.ctx = ctx
	a.loadCustomNames()
	a.loadBehaviour()
	go a.resealSnaps()
	go a.every(ctx, "connections", time.Minute, a.pollStates)
	for _, s := range a.ags {
		go a.everyLink(ctx, "queries from "+s.link, s.link, 20*time.Second, func(c context.Context) error { return a.pollAdGuard(c, s) })
	}
	go a.every(ctx, "dns history purge", time.Hour, func(context.Context) error { a.purgeDNS(); return nil })
	// refill the live view from history so a restart does not start empty
	a.fw = a.st.RecentFw(fwRing)
	a.alerts = a.queryAlerts(ctx, `ORDER BY ts DESC LIMIT ?`, alertRing)
	a.refillCounts(ctx, time.Now())
	go a.notif.Run(ctx)
	// a short wait: OPNsense may be off or still starting, and the page opens only after this.
	// The poller below asks again at once
	first, stop := context.WithTimeout(ctx, startWait)
	a.loadInterfaces(first)
	stop()
	a.loadMore()    // before anything is polled: a new device must not slip in ahead of the setting
	a.knownDNS(nil) // and before the first scan of the state table
	go a.every(ctx, "interfaces", 10*time.Minute, a.loadInterfaces)
	go a.opn.StreamForever(ctx, "firewall log", "/api/diagnostics/firewall/stream_log", 5*time.Minute, a.onFw, a.streamState("firewall"))
	go a.opn.StreamForever(ctx, "traffic", "/api/diagnostics/traffic/stream/2", time.Minute, a.onTraffic, a.streamState("traffic"))
	go a.opn.StreamForever(ctx, "cpu", "/api/diagnostics/cpu_usage/stream", time.Minute, a.onCPU, a.streamState("cpu"))
	go a.every(ctx, "alerts", 5*time.Second, a.pollAlerts)
	go a.every(ctx, "threat counts", 10*time.Second, a.recountThreats)
	go a.loopTop(ctx)
	go a.every(ctx, "health", 10*time.Second, a.pollHealth)
	go a.every(ctx, "wireguard", 30*time.Second, a.pollWG)
	go a.every(ctx, "devices", time.Minute, a.pollDevices)
	go a.every(ctx, "new devices", heldPeriod, a.pollHeld)
	go a.every(ctx, "blocked", 5*time.Minute, a.pollBlocked)
	go a.every(ctx, "zenarmor", time.Minute, a.pollZenarmor)
	go a.ticker(ctx)
	a.startExtras(ctx)
	go a.watchLinks(ctx)
	a.startMore(ctx)
}

func (a *App) every(ctx context.Context, name string, d time.Duration, fn func(context.Context) error) {
	a.everyLink(ctx, name, linkPollers[name], d, fn)
}

// everyLink is every for a poller whose result says whether the connection
// named link works (see links.go).
func (a *App) everyLink(ctx context.Context, name, link string, d time.Duration, fn func(context.Context) error) {
	fails, worked := 0, false
	for {
		err := fn(ctx)
		wait := d
		if err == nil {
			worked = true
		} else if fails++; !worked {
			wait = retryWait(fails, d)
		}
		if err != nil && ctx.Err() == nil {
			log.Printf("%s: %v", name, err)
		}
		if link != "" && ctx.Err() == nil {
			a.linkResult(link, err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// startWait is how long a start waits for the names of the interfaces.
var startWait = 3 * time.Second

// firstRetry is how soon a poller that never worked yet asks again.
var firstRetry = 15 * time.Second

// retryWait: OPNsense may still be starting when fwdash is up, after a power
// cut for example. So a poller that never worked yet asks again soon, and then
// waits twice as long each time, up to its own interval d.
func retryWait(fails int, d time.Duration) time.Duration {
	w := firstRetry
	for ; fails > 1 && w < d; fails-- {
		w *= 2
	}
	return min(w, d)
}

func (a *App) streamState(name string) func(bool) {
	return func(up bool) {
		a.mu.Lock()
		a.streams[name] = up
		a.mu.Unlock()
	}
}

// ---------- pollers ----------

func (a *App) startExtras(ctx context.Context) {
	a.loadMuted()
	a.loadClientCountries()
	a.hosts.run(ctx)
	a.domains.run(ctx)
	go a.every(ctx, "dns queries", 20*time.Second, a.pollDNS)
	go a.every(ctx, "crowdsec", time.Minute, a.pollCrowdSec)
	go a.every(ctx, "rule usage", 5*time.Minute, a.pollRules)
	// cheap: reads the result of the last check OPNsense made, it does not start one
	go a.every(ctx, "firmware", 5*time.Minute, a.pollFirmware)
	// makes OPNsense look for updates (it only does that itself when its dashboard is open)
	go a.firmwareLoop(ctx)
	go a.every(ctx, "config", time.Minute, a.pollConfig)
	go a.every(ctx, "weekly summary", 5*time.Minute, a.checkWeekly)
}

func (a *App) startMore(ctx context.Context) {
	if a.sink != nil {
		a.sinkMarkAll() // compare every configured device with OPNsense once after a start (needs loadMore first)
		go a.every(ctx, "sinkhole", time.Minute, a.sinkRetry)
	}
	go a.every(ctx, "exposure", 5*time.Minute, a.pollExposure)
	go a.every(ctx, "logins", time.Minute, a.pollLogins)
	go a.every(ctx, "certificates", time.Hour, a.pollCerts)
	go a.every(ctx, "services", time.Minute, a.pollServices)
	go a.every(ctx, "interface health", time.Minute, a.pollIfHealth)
	go a.every(ctx, "pause expiry", 30*time.Second, a.expirePauses)
	go a.every(ctx, "pause schedules", 30*time.Second, a.applySchedules)
	go a.every(ctx, "data limits", 10*time.Minute, a.checkLimits)
	go func() { // the first copy waits until the start is over: it reads the whole database
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Minute):
		}
		a.every(ctx, "backup", time.Hour, a.backupDaily)
	}()
}
