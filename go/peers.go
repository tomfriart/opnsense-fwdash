package main

// Per-device destinations and countries, and the new-country alert.

import (
	"strings"
	"time"
)

type peerAcc struct {
	bytes int64
	cc    string
}

// accPeers is called with a.mu held, from pollTop.
// It returns, per country the client never used before, the server that brought it.
func (a *App) accPeers(t *Talker, dt float64) (newCC []Peer) {
	for _, p := range t.Peers {
		if p.CC == "" || p.CC == "LAN" {
			continue
		}
		k := t.IP + "|" + p.Addr
		acc := a.peerMin[k]
		if acc == nil {
			acc = &peerAcc{cc: p.CC}
			a.peerMin[k] = acc
		}
		acc.bytes += int64(float64(p.Bps) * dt / 8)
		known := a.clientCC[t.IP]
		if known == nil {
			known = map[string]bool{}
			a.clientCC[t.IP] = known
		}
		if !known[p.CC] {
			known[p.CC] = true
			newCC = append(newCC, p)
		}
	}
	return
}

func (a *App) noteNewCountries(t Talker, peers []Peer) {
	now := time.Now().UnixMilli()
	for _, p := range peers {
		a.st.db.Exec(`INSERT OR IGNORE INTO client_cc VALUES(?,?,?)`, t.IP, p.CC, now)
	}
	a.mu.RLock()
	since, ok := a.clientSince[t.IP]
	a.mu.RUnlock()
	if !ok {
		a.mu.Lock()
		a.clientSince[t.IP] = now
		a.mu.Unlock()
		return
	}
	if now-since < 24*3600*1000 {
		return // still learning this device's normal countries
	}
	cfg := a.notif.Settings()
	if cfg.NewCountryScope != "all" && !strings.Contains(strings.ToUpper(t.Iface), "IOT") {
		return
	}
	name := t.Name
	if name == "" {
		name = t.IP
	}
	for _, p := range peers {
		a.notif.Fire("new_country", "ncc:"+t.IP+":"+p.CC, "New country for "+name+": "+countryName(p.CC),
			a.describeNewPeer(t, name, p, 2*time.Second), false)
	}
}

func (a *App) loadClientCountries() {
	rows, err := a.st.db.Query(`SELECT ip, cc, first_seen FROM client_cc`)
	if err != nil {
		return
	}
	defer rows.Close()
	a.mu.Lock()
	defer a.mu.Unlock()
	for rows.Next() {
		var ip, cc string
		var ts int64
		rows.Scan(&ip, &cc, &ts)
		if a.clientCC[ip] == nil {
			a.clientCC[ip] = map[string]bool{}
		}
		a.clientCC[ip][cc] = true
		if s, ok := a.clientSince[ip]; !ok || ts < s {
			a.clientSince[ip] = ts
		}
	}
}
