package main

// The live firewall log stream.

import (
	"time"
)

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
		a.minBlocks++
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
