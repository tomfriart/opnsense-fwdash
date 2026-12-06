package main

// Zenarmor (os-sensei plugin) on the same OPNsense, read from its own API
// at /api/zenarmor/status. Only that one call is used: it already carries
// engine health, threat counters and the top lists of the Zenarmor dashboard.

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

type ZenItem struct {
	Label string `json:"label"`
	N     int64  `json:"n"`
}

type Zenarmor struct {
	Installed  bool      `json:"installed"`
	Engine     bool      `json:"engine"`   // packet engine (eastpect) running
	Database   bool      `json:"database"` // reporting database running
	DBName     string    `json:"dbName"`
	CTI        bool      `json:"cti"` // cloud threat intelligence reachable
	CTIms      int64     `json:"ctiMs"`
	Mode       string    `json:"mode"` // deployment mode, e.g. routed
	Version    string    `json:"version"`
	Bypass     bool      `json:"bypass"`
	Threats    int64     `json:"threats"` // detected (counted by Zenarmor over its dashboard period)
	Blocked    int64     `json:"blocked"`
	Devices    int64     `json:"devices"`
	ThreatCats []ZenItem `json:"threatCats"`
	Hosts      []ZenItem `json:"hosts"` // bytes
	Apps       []ZenItem `json:"apps"`  // bytes
	Ifaces     []string  `json:"ifaces"`
	Updated    int64     `json:"updated"`
	Error      string    `json:"error,omitempty"`
}

type zenChart struct {
	Labels   []string `json:"labels"`
	Datasets []struct {
		Data []int64 `json:"data"`
	} `json:"datasets"`
}

func (c zenChart) items() []ZenItem {
	out := []ZenItem{}
	if len(c.Datasets) == 0 {
		return out
	}
	for i, l := range c.Labels {
		if i < len(c.Datasets[0].Data) {
			out = append(out, ZenItem{Label: l, N: c.Datasets[0].Data[i]})
		}
	}
	return out
}

// ParseZenarmor reads /api/zenarmor/status.
func ParseZenarmor(b []byte) (Zenarmor, error) {
	var r struct {
		Mode string `json:"deployment_mode"`
		CTI  []struct {
			Healthy bool  `json:"isHealthy"`
			RTT     int64 `json:"rtt"`
		} `json:"cti"`
		Eastpect struct {
			Status bool `json:"status"`
			Bypass struct {
				Enabled int `json:"enabled"`
			} `json:"bypass"`
		} `json:"eastpect"`
		Engine struct {
			Version string `json:"version"`
		} `json:"engine"`
		Database struct {
			Status bool `json:"status"`
			Info   struct {
				Name string `json:"name"`
			} `json:"info"`
		} `json:"database"`
		Threats  int64    `json:"threat_detected"`
		Blocked  int64    `json:"threat_detected_blocked"`
		Devices  int64    `json:"active_device"`
		TopThr   zenChart `json:"top_detect_threats"`
		TopHosts zenChart `json:"top_local_hosts"`
		TopApps  zenChart `json:"top_apps_categories"`
		Ifaces   []struct {
			Interface string   `json:"interface"`
			Tags      []string `json:"tags"`
		} `json:"interfaces_list"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return Zenarmor{}, err
	}
	z := Zenarmor{
		Installed: true, Engine: r.Eastpect.Status, Bypass: r.Eastpect.Bypass.Enabled != 0,
		Database: r.Database.Status, DBName: r.Database.Info.Name,
		Mode: strings.TrimSuffix(r.Mode, "G"), Version: r.Engine.Version,
		Threats: r.Threats, Blocked: r.Blocked, Devices: r.Devices,
		ThreatCats: r.TopThr.items(), Hosts: r.TopHosts.items(), Apps: r.TopApps.items(),
		Ifaces: []string{},
	}
	for _, c := range r.CTI {
		if c.Healthy {
			z.CTI, z.CTIms = true, c.RTT
		}
	}
	for _, i := range r.Ifaces {
		z.Ifaces = append(z.Ifaces, i.Interface+" ("+strings.Join(i.Tags, ",")+")")
	}
	sort.Slice(z.ThreatCats, func(i, j int) bool { return z.ThreatCats[i].N > z.ThreatCats[j].N })
	return z, nil
}

// dangerous threat categories: these notify. Parked domains, newly registered
// sites and the like are shown on the card but are too common to notify.
var zenDanger = regexp.MustCompile(`(?i)malware|virus|phish|botnet|command|c2|spyware|ransom|crypto|mining|exploit|trojan|spam|fraud|compromis|dangerous|hacking`)

func (a *App) pollZenarmor(ctx context.Context) error {
	var raw json.RawMessage
	err := a.opn.Get(ctx, "/api/zenarmor/status", &raw)
	if err != nil {
		if strings.Contains(err.Error(), "HTTP 404") { // plugin not installed
			a.setZen(Zenarmor{Updated: time.Now().UnixMilli()})
			return nil
		}
		return err
	}
	z, err := ParseZenarmor(raw)
	if err != nil {
		return err
	}
	z.Updated = time.Now().UnixMilli()
	old := a.setZen(z)
	a.checkZen(old, z)
	return nil
}

func (a *App) setZen(z Zenarmor) (old Zenarmor) {
	a.mu.Lock()
	old = a.zen
	a.zen = z
	a.mu.Unlock()
	a.hub.Send("zenarmor", z)
	return old
}

// checkZen compares with the previous poll. Zenarmor's counters cover a
// rolling period, so they can also go down: only increases are news.
func (a *App) checkZen(old, z Zenarmor) {
	if !old.Installed || !z.Installed {
		return
	}
	prev := map[string]int64{}
	for _, c := range old.ThreatCats {
		prev[c.Label] = c.N
	}
	var parts []string
	var n int64
	for _, c := range z.ThreatCats {
		if d := c.N - prev[c.Label]; d > 0 && zenDanger.MatchString(c.Label) {
			parts = append(parts, fmt.Sprintf("%s +%d", c.Label, d))
			n += d
		}
	}
	if n > 0 {
		blocked := ""
		if d := z.Blocked - old.Blocked; d > 0 {
			blocked = fmt.Sprintf(" %d blocked.", d)
		}
		// the key changes every time: each new detection is news, Fire's
		// 30-minute cooldown would hide later ones
		a.notif.Fire("zenarmor_threat", fmt.Sprintf("zen:%d", z.Updated), "Zenarmor: threat detected",
			fmt.Sprintf("%s.%s Open Zenarmor → Reports → Security to see which device.", strings.Join(parts, ", "), blocked), true)
	}
	if old.Engine && !z.Engine {
		a.notif.Fire("zenarmor_down", "zen:engine", "Zenarmor stopped",
			"The Zenarmor packet engine on OPNsense is not running: traffic is not being inspected or filtered by Zenarmor.", true)
	}
	if !old.Bypass && z.Bypass {
		a.notif.Fire("zenarmor_down", "zen:bypass", "Zenarmor in bypass mode",
			"Zenarmor passes all traffic without inspecting it (bypass mode).", true)
	}
}
