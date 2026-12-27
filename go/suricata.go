package main

// Suricata alerts: polling, and the severity of a rule.

import (
	"context"
	"encoding/json"
	"net"
	"time"
)

// alertRemote is the outside party of an alert, for its country and place on
// the map: the real sender behind our own proxy, else the public side.
func alertRemote(al Alert) string {
	if al.Real != "" {
		return al.Real
	}
	if ip := net.ParseIP(al.Src); ip != nil && isPrivate(ip) {
		return al.Dst
	}
	return al.Src
}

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
		if al.Iface == "" {
			al.Iface = a.alertIface(al.Src, al.Dst) // Divert (IPS) mode names no interface
		}
		if al.Real != "" && !a.trustedProxy(al.Src) {
			al.Real = "" // only a proxy of ours may name the real sender
		}
		remote := alertRemote(al)
		if al.Real != "" {
			al.Via = a.proxyVia(al.Src)
		}
		al.CC = a.geo.Lookup(remote).CC
		al.LL = a.geo.latLon(remote)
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
				var acts []Act
				if al.Real == "" { // behind a proxy of ours, blocking the sender here does not stop it
					acts = a.blockButton(ctx, al.Src)
				}
				a.notif.Fire("threat_high", "threat:"+al.Src, title, body, true, acts...)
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
