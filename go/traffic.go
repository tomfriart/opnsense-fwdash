package main

// Interfaces, and the traffic and CPU streams.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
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
