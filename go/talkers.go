package main

// Top talkers per interface: who talks to whom, and how fast.

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"sort"
	"strings"
	"time"
)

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
	sample := ClientSample{TS: now, Down: map[string]int64{}, Up: map[string]int64{}, NetDown: map[string]int64{}, NetUp: map[string]int64{}}
	cbps := map[string]int64{}
	a.mu.Lock()
	for i := range talkers {
		t := &talkers[i]
		t.Name = a.nameOf(t.IP)
		sample.Down[t.IP] += t.Down
		sample.Up[t.IP] += t.Up
		m := a.clientMin[t.IP]
		a.clientMin[t.IP] = [2]int64{m[0] + int64(float64(t.Down)*dt/8), m[1] + int64(float64(t.Up)*dt/8)}
		// data use counts internet traffic only, not backups to the NAS
		share := internetShare(*t)
		sample.NetDown[t.IP] += int64(float64(t.Down) * share)
		sample.NetUp[t.IP] += int64(float64(t.Up) * share)
		n := a.clientNet[t.IP]
		a.clientNet[t.IP] = [2]int64{n[0] + int64(float64(t.Down)*share*dt/8), n[1] + int64(float64(t.Up)*share*dt/8)}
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
