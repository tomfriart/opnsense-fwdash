package main

// Interfaces, and the traffic and CPU streams.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
)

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
	devs := map[string]string{} // key -> device
	for k, v := range tr.Interfaces {
		keys[k] = v.Name
		devs[k] = v.Device
		if _, ok := names[v.Device]; !ok {
			names[v.Device] = v.Name
		}
	}
	var addrs map[string]struct {
		IPv4 []struct {
			IPAddr string `json:"ipaddr"`
			Bits   int    `json:"subnetbits"`
		} `json:"ipv4"`
		VLAN struct {
			Parent string `json:"parent"`
		} `json:"vlan"`
	}
	fwIPs := map[string]bool{}
	var nets []ifNet
	parent := map[string]string{} // VLAN device -> the port it runs on
	if a.opn.Get(ctx, "/api/diagnostics/interface/get_interface_config", &addrs) == nil {
		for dev, v := range addrs {
			if v.VLAN.Parent != "" {
				parent[dev] = v.VLAN.Parent
			}
			for _, x := range v.IPv4 {
				fwIPs[x.IPAddr] = true
				if _, n, err := net.ParseCIDR(fmt.Sprintf("%s/%d", x.IPAddr, x.Bits)); err == nil && x.Bits > 0 && dev != "lo0" {
					name := names[dev]
					if name == "" {
						name = dev
					}
					nets = append(nets, ifNet{name: name, device: dev, net: n, ip: x.IPAddr})
				}
			}
		}
	}
	a.mu.Lock()
	a.ifnames, a.ifkeys, a.ifdevs = names, keys, devs
	if len(nets) > 0 {
		a.ifnets = nets
		a.vlanKids = vlanKids(devs, parent)
	}
	if len(fwIPs) > 0 {
		a.fwIPs = fwIPs
	}
	a.mu.Unlock()
	return nil
}

// ---------- traffic ----------

// rawIf is one interface in the traffic stream: bytes since the last sample.
type rawIf struct {
	In   int64  `json:"inbytes"`
	Out  int64  `json:"outbytes"`
	Name string `json:"name"`
}

// vlanKids lists, per interface, the assigned interfaces that are VLANs on
// its port: devs is interface key -> device, parent is VLAN device -> port.
func vlanKids(devs, parent map[string]string) map[string][]string {
	byDev := map[string]string{}
	for k, d := range devs {
		byDev[d] = k
	}
	kids := map[string][]string{}
	for k, d := range devs {
		if pk, ok := byDev[parent[d]]; ok && parent[d] != "" {
			kids[pk] = append(kids[pk], k)
		}
	}
	for _, l := range kids {
		sort.Strings(l)
	}
	return kids
}

// ifaceRates turns one stream sample into bytes per series. A port's
// counters include the frames of the VLANs on it, so those are taken off:
// otherwise a VLAN on the WAN port would count as internet traffic. The
// interface OPNsense calls "wan" is always the "WAN" series; another one
// described as "WAN" gets its key added.
func ifaceRates(ifs map[string]rawIf, kids map[string][]string) map[string][2]int64 {
	out := map[string][2]int64{}
	for k, v := range ifs {
		in, o := v.In, v.Out
		for _, c := range kids[k] {
			in -= ifs[c].In
			o -= ifs[c].Out
		}
		name := v.Name
		switch {
		case k == "wan":
			name = "WAN"
		case strings.EqualFold(name, "WAN") || name == "":
			name = strings.TrimSpace(name + " (" + k + ")")
		}
		out[name] = [2]int64{max(in, 0), max(o, 0)}
	}
	return out
}

func (a *App) onTraffic(b []byte) {
	var r struct {
		Time       float64          `json:"time"`
		Interfaces map[string]rawIf `json:"interfaces"`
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
	for name, v := range ifaceRates(r.Interfaces, a.vlanKids) {
		s := TrafficSample{TS: ts, In: int64(float64(v[0]*8) / dt), Out: int64(float64(v[1]*8) / dt)}
		ring := append(a.traffic[name], s)
		if len(ring) > trafRing {
			ring = ring[len(ring)-trafRing:]
		}
		a.traffic[name] = ring
		m := a.trafMin[name]
		a.trafMin[name] = [2]int64{m[0] + v[0], m[1] + v[1]}
		out[name] = s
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
