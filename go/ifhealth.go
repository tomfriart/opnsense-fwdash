package main

// Interface errors and drops, DHCP pool use, and temperatures.

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type IfHealth struct {
	Name      string `json:"name"`
	Device    string `json:"device"`
	InErrors  int64  `json:"inErrors"`
	OutErrors int64  `json:"outErrors"`
	Drops     int64  `json:"drops"`
	Coll      int64  `json:"collisions"`
	// change over the last hour (first hour after start: since start)
	DInErrors  int64 `json:"dInErrors"`
	DOutErrors int64 `json:"dOutErrors"`
	DDrops     int64 `json:"dDrops"`
	Span       int64 `json:"span"` // seconds the deltas cover
}

type Pool struct {
	Name  string `json:"name"`
	Range string `json:"range"`
	Size  int    `json:"size"`
	Used  int    `json:"used"`
}

type Temp struct {
	Name string  `json:"name"`
	C    float64 `json:"c"`
}

var ifKey = regexp.MustCompile(`^\[([^\]]+)\] \(([^)]+)\) / ..:..:..:..:..:..$`)

func ParseIfStats(b []byte) ([]IfHealth, error) {
	var r struct {
		Statistics map[string]struct {
			Name   string `json:"name"`
			InErr  int64  `json:"received-errors"`
			OutErr int64  `json:"send-errors"`
			Drops  int64  `json:"dropped-packets"`
			Coll   int64  `json:"collisions"`
		} `json:"statistics"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	out := []IfHealth{}
	for k, v := range r.Statistics {
		m := ifKey.FindStringSubmatch(k) // one line per NIC: "[LAN] (em0) / mac"
		if m == nil {
			continue
		}
		out = append(out, IfHealth{Name: m[1], Device: m[2], InErrors: v.InErr, OutErrors: v.OutErr, Drops: v.Drops, Coll: v.Coll})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func ip4(s string) uint32 {
	ip := net.ParseIP(strings.TrimSpace(s)).To4()
	if ip == nil {
		return 0
	}
	return binary.BigEndian.Uint32(ip)
}

func ParsePools(b []byte) ([]Pool, error) {
	var r struct {
		Rows []struct {
			Subnet string `json:"subnet"`
			Pools  string `json:"pools"`
			Desc   string `json:"description"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	out := []Pool{}
	for _, x := range r.Rows {
		for _, rng := range strings.Split(x.Pools, "\n") {
			p := strings.SplitN(strings.TrimSpace(rng), "-", 2)
			if len(p) != 2 {
				continue
			}
			lo, hi := ip4(p[0]), ip4(p[1])
			if lo == 0 || hi < lo {
				continue
			}
			name := x.Desc
			if name == "" {
				name = x.Subnet
			}
			out = append(out, Pool{Name: name, Range: strings.TrimSpace(rng), Size: int(hi - lo + 1)})
		}
	}
	return out, nil
}

type ifSnap struct {
	at   time.Time
	vals map[string][3]int64
}

func (a *App) pollIfHealth(ctx context.Context) error {
	var st, subnets, temps json.RawMessage
	if err := a.opn.Get(ctx, "/api/diagnostics/interface/get_interface_statistics", &st); err != nil {
		return err
	}
	ifs, err := ParseIfStats(st)
	if err != nil {
		return err
	}
	// deltas against the oldest snapshot within the last hour
	now := time.Now()
	cur := ifSnap{at: now, vals: map[string][3]int64{}}
	for _, x := range ifs {
		cur.vals[x.Device] = [3]int64{x.InErrors, x.OutErrors, x.Drops}
	}
	a.ifSnaps = append(a.ifSnaps, cur)
	for len(a.ifSnaps) > 1 && now.Sub(a.ifSnaps[0].at) > time.Hour {
		a.ifSnaps = a.ifSnaps[1:]
	}
	base := a.ifSnaps[0]
	for i := range ifs {
		if v, ok := base.vals[ifs[i].Device]; ok {
			ifs[i].DInErrors, ifs[i].DOutErrors, ifs[i].DDrops = ifs[i].InErrors-v[0], ifs[i].OutErrors-v[1], ifs[i].Drops-v[2]
			ifs[i].Span = int64(now.Sub(base.at).Seconds())
		}
	}
	var pools []Pool
	if a.opn.Get(ctx, "/api/kea/dhcpv4/search_subnet", &subnets) == nil {
		pools, _ = ParsePools(subnets)
		a.mu.RLock()
		if len(a.leases) == 0 { // device list not loaded yet: keep the last numbers
			pools = a.more.Pools
			a.mu.RUnlock()
			goto temps
		}
		for i := range pools {
			p := strings.SplitN(pools[i].Range, "-", 2)
			lo, hi := ip4(p[0]), ip4(p[1])
			for _, l := range a.leases {
				if v := ip4(l.IP); v >= lo && v <= hi {
					pools[i].Used++
				}
			}
		}
		a.mu.RUnlock()
	}
temps:
	a.knownDNS(subnets) // nil without Kea: the AdGuard servers still count
	var tl []Temp
	if a.opn.Get(ctx, "/api/diagnostics/system/system_temperature", &temps) == nil {
		var raw []struct {
			Device string `json:"device"`
			Type   string `json:"type_translated"`
			T      string `json:"temperature"`
		}
		json.Unmarshal(temps, &raw)
		for _, t := range raw {
			c, err := strconv.ParseFloat(t.T, 64)
			if err == nil {
				name := t.Type
				if name == "" {
					name = t.Device
				}
				tl = append(tl, Temp{Name: name + " " + strings.TrimSuffix(strings.TrimPrefix(t.Device, "hw.acpi.thermal."), ".temperature"), C: c})
			}
		}
	}
	a.mu.Lock()
	a.more.IfHealth, a.more.Pools, a.more.Temps = ifs, pools, tl
	a.mu.Unlock()
	a.sendMore("ifhealth")
	for _, p := range pools {
		if p.Size > 0 && float64(p.Used)/float64(p.Size) >= 0.9 {
			a.notif.FireOnce("dhcp_pool", "pool:"+p.Name+":"+time.Now().Format("2006-01-02"), "DHCP pool almost full: "+p.Name,
				fmt.Sprintf("%d of %d addresses in %s (%s) are in use", p.Used, p.Size, p.Name, p.Range), false)
		}
	}
	return nil
}
