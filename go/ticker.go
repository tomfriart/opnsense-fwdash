package main

// The ticker: KPIs, the state a new page starts from, and the per-minute
// rollups written to the database.

import (
	"context"
	"encoding/json"
	"log"
	"sort"
	"strings"
	"time"
)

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
	APIWhy    string          `json:"apiWhy,omitempty"`   // why the OPNsense API does not answer
	APISince  int64           `json:"apiSince,omitempty"` // since when (ms)
}

func (a *App) kpi() KPI {
	b, p := a.perMinute()
	k := KPI{BlocksMin: b, PassesMin: p, BlockAvg: int64(a.blockAvg), APIWhy: a.apiWhy, APISince: a.apiSince}
	if c := a.threats1h; c != nil {
		k.High1h, k.Low1h, k.Threats1h = c["High"], c["Low"], c["High"]+c["Med"]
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
			if c, ok := a.addCount(time.Now()); ok {
				a.hub.Send("counts", c)
			}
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
	traf, clients, inet := a.trafMin, a.clientMin, a.clientNet
	a.trafMin, a.clientMin, a.clientNet = map[string][2]int64{}, map[string][2]int64{}, map[string][2]int64{}
	cur := a.countries[len(a.countries)-1]
	a.countries = append(a.countries, countryMinute{ts: m, bytes: map[string]int64{}, blocks: map[string]int64{}})
	if len(a.countries) > countryMins+1 {
		a.countries = a.countries[len(a.countries)-countryMins-1:]
	}
	// every block counts, as in "Blocks / min" (cur.blocks has only those with a country)
	blocks := a.minBlocks
	a.minBlocks = 0
	prevAvg := a.blockAvg
	partial := ts == a.startMin // fwdash started during that minute
	switch {
	case partial:
	case a.blockAvg == 0:
		a.blockAvg = float64(blocks)
	default:
		a.blockAvg = a.blockAvg*0.95 + float64(blocks)*0.05
	}
	a.mu.Unlock()
	a.st.AddMinute(ts, traf, clients, inet, cur.bytes)
	a.flushExtras(ts)
	geo := a.geoSnapshot()
	a.hub.Send("geo", geo)
	if !partial {
		a.checkBlockSpike(blocks, prevAvg)
	}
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
	changes := a.changesNow()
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
		"changes":    changes,
		"fw":         append([]FwEvent(nil), a.fw...),
		"alerts":     append([]Alert(nil), a.alerts...),
		"kpi":        a.kpi(),
		"counts":     a.counts,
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
		"audit":      a.audit,
		"selfAudit":  a.selfAudit,
		"app":        version,
		"configs":    a.configs,
		"muted":      a.muted,
		"fwIPs":      a.fwIPs,
		"dnsClients": a.domains.usingUnbound(),
		"dnsBypass":  bypass,
		"dnsServers": a.dnsServers,
		"sink":       a.sinkIP(),
		"keepDays":   a.st.keepDays(),
	})
}

// flushExtras writes per-minute gateway and peer rollups.
func (a *App) flushExtras(ts int64) {
	a.mu.Lock()
	gw, peers := a.gwMin, a.peerMin
	a.gwMin, a.peerMin = map[string]*gwAcc{}, map[string]*peerAcc{}
	a.mu.Unlock()
	tx, err := a.st.db.Begin()
	if err != nil {
		return
	}
	for name, g := range gw {
		d, l := g.minute()
		tx.Exec(`INSERT INTO gw VALUES(?,?,?,?,?)`, ts, name, d, l, g.down)
	}
	// keep the 15 biggest destinations per client per minute
	per := map[string][]struct {
		remote string
		p      *peerAcc
	}{}
	for k, p := range peers {
		i := strings.IndexByte(k, '|')
		per[k[:i]] = append(per[k[:i]], struct {
			remote string
			p      *peerAcc
		}{k[i+1:], p})
	}
	for client, list := range per {
		sort.Slice(list, func(i, j int) bool { return list[i].p.bytes > list[j].p.bytes })
		for i, x := range list {
			if i >= 15 || x.p.bytes <= 0 {
				break
			}
			tx.Exec(`INSERT INTO peers VALUES(?,?,?,?,?)`, ts, client, x.remote, x.p.cc, x.p.bytes)
		}
	}
	if err := tx.Commit(); err != nil {
		log.Printf("store extras: %v", err)
	}
}
