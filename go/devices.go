package main

// Devices from the DHCP leases and the ARP table, and the device details API.

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"sort"
	"time"
)

func (a *App) pollDevices(ctx context.Context) error {
	a.devRun.Lock()
	defer a.devRun.Unlock()
	a.devMu.Lock()
	a.devAt = time.Now()
	a.devMu.Unlock()
	var raw json.RawMessage
	if err := a.opn.Get(ctx, "/api/kea/leases4/search", &raw); err != nil {
		return err
	}
	leases, err := ParseKea(raw)
	if err != nil {
		return err
	}
	var arpRaw json.RawMessage
	var arp []ArpEntry
	present := map[string]bool{}
	arpOK := false
	if err := a.opn.Get(ctx, "/api/diagnostics/interface/search_arp", &arpRaw); err == nil {
		if arp, err = ParseArp(arpRaw); err == nil {
			leases, present = MergeArp(leases, arp)
			arpOK = true
		}
	} else {
		log.Printf("arp: %v", err)
	}
	known, err := a.st.Devices()
	if err != nil {
		return err
	}
	held, err := a.holdNew(ctx, known, leases, present, time.Now()) // before they are stored as known
	if err != nil {
		return err
	}
	a.keepKnown(known, leases, present, time.Now())
	fresh := a.st.UpsertDevices(leases, time.Now().UnixMilli())
	devs, err := a.st.Devices()
	if err != nil {
		log.Printf("devices: %v", err)
		devs = known
	}
	names := map[string]string{}
	for _, l := range leases {
		if l.Hostname != "" {
			names[l.IP] = l.Hostname
		}
	}
	a.mu.Lock()
	a.leases, a.devices, a.names, a.present = leases, devs, names, present
	a.mu.Unlock()
	a.hub.Send("devices", a.deviceList())
	failed := a.syncHeld(ctx, leases, arp)
	if failed == nil && len(held) > 0 {
		if ps, err := a.pauseStatus(ctx); err == nil {
			keys := []string{}
			for _, h := range held {
				keys = append(keys, h.Key)
			}
			failed = heldRule(ps, keys)
		}
	}
	for _, l := range fresh {
		_, waits := held[l.MAC]
		a.tellHeld(ctx, l, waits, failed)
	}
	a.checkWatch(arpOK, time.Now())
	return nil
}

type DeviceView struct {
	Device
	Online bool  `json:"online"`
	Down   int64 `json:"down"`
	Up     int64 `json:"up"`
	New    bool  `json:"new"`
}

func (a *App) deviceList() []DeviceView {
	a.mu.RLock()
	defer a.mu.RUnlock()
	rate := map[string][2]int64{}
	for _, t := range a.talkers {
		r := rate[t.IP]
		rate[t.IP] = [2]int64{r[0] + t.Down, r[1] + t.Up}
	}
	now := time.Now()
	var out []DeviceView
	for _, l := range a.leases {
		d := a.devices[l.MAC]
		if d.MAC == "" {
			d = Device{MAC: l.MAC, IP: l.IP, Name: l.Hostname, Vendor: l.Vendor, Iface: l.Iface}
		}
		d.IP = l.IP
		if n := a.custom[l.IP]; n != "" {
			d.Name = n
		}
		r := rate[l.IP]
		out = append(out, DeviceView{Device: d, Online: a.present[l.MAC], Down: r[0], Up: r[1],
			New: d.FirstSeen > 0 && now.Sub(time.UnixMilli(d.FirstSeen)) < 24*time.Hour})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].New != out[j].New {
			return out[i].New
		}
		ri, rj := out[i].Down+out[i].Up, out[j].Down+out[j].Up
		if ri != rj {
			return ri > rj
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// ---------- device detail ----------

type Dest struct {
	IP     string `json:"ip"`
	CC     string `json:"cc"`
	Org    string `json:"org"`
	Domain string `json:"domain,omitempty"`
	Host   string `json:"host,omitempty"`
	Bytes  int64  `json:"bytes"`
}

func (a *App) handleDevice(w http.ResponseWriter, r *http.Request) {
	ip := net.ParseIP(r.URL.Query().Get("ip"))
	if ip == nil {
		jsonErr(w, 400, "invalid IP")
		return
	}
	ipS := ip.String()
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	db := a.st.db
	now := time.Now()
	week := now.Add(-7 * 24 * time.Hour).UnixMilli()
	out := map[string]any{"ip": ipS}

	for _, d := range a.deviceList() {
		if d.IP == ipS {
			out["device"] = d
		}
	}
	a.mu.RLock()
	out["name"] = a.nameOf(ipS)
	for _, t := range a.talkers {
		if t.IP == ipS {
			out["now"] = t
		}
	}
	a.mu.RUnlock()

	// data use per local day, last 7 days (oldest first)
	type day struct {
		Day  string `json:"day"`
		Down int64  `json:"down"`
		Up   int64  `json:"up"`
	}
	days := make([]day, 7)
	start := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).AddDate(0, 0, -6)
	for i := range days {
		days[i].Day = start.AddDate(0, 0, i).Format("Mon 2 Jan")
	}
	if rows, err := db.QueryContext(ctx, `SELECT ts, down, up FROM clients WHERE ip=? AND ts>=?`, ipS, start.UnixMilli()); err == nil {
		for rows.Next() {
			var ts, d, u int64
			rows.Scan(&ts, &d, &u)
			t := time.UnixMilli(ts)
			i := int(time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location()).Sub(start).Hours()/24 + 0.5)
			if i >= 0 && i < 7 {
				days[i].Down += d
				days[i].Up += u
			}
		}
		rows.Close()
	}
	out["days"] = days

	dests := []Dest{}
	if rows, err := db.QueryContext(ctx, `SELECT remote, cc, SUM(bytes) b FROM peers WHERE client=? AND ts>=? GROUP BY remote ORDER BY b DESC LIMIT 15`, ipS, week); err == nil {
		for rows.Next() {
			var d Dest
			rows.Scan(&d.IP, &d.CC, &d.Bytes)
			d.Org = a.geo.Lookup(d.IP).Org
			d.Domain = a.domains.lookup(ipS, d.IP)
			if d.Domain == "" {
				d.Host = a.hosts.get(d.IP)
			}
			dests = append(dests, d)
		}
		rows.Close()
	}
	out["dests"] = dests
	out["dnsBypass"] = a.dnsBypassList(ipS)
	out["newBehaviour"] = a.newBehaviourList(ipS)
	out["domains"] = a.topDomains(ctx, ipS)

	type cc struct {
		CC        string `json:"cc"`
		Bytes     int64  `json:"bytes"`
		FirstSeen int64  `json:"firstSeen"`
	}
	ccs := map[string]*cc{}
	if rows, err := db.QueryContext(ctx, `SELECT cc, first_seen FROM client_cc WHERE ip=?`, ipS); err == nil {
		for rows.Next() {
			c := &cc{}
			rows.Scan(&c.CC, &c.FirstSeen)
			ccs[c.CC] = c
		}
		rows.Close()
	}
	if rows, err := db.QueryContext(ctx, `SELECT cc, SUM(bytes) FROM peers WHERE client=? AND ts>=? GROUP BY cc`, ipS, week); err == nil {
		for rows.Next() {
			var k string
			var b int64
			rows.Scan(&k, &b)
			if ccs[k] == nil {
				ccs[k] = &cc{CC: k}
			}
			ccs[k].Bytes = b
		}
		rows.Close()
	}
	list := []*cc{}
	for _, c := range ccs {
		list = append(list, c)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Bytes > list[j].Bytes })
	out["countries"] = list
	a.mu.RLock()
	out["learningSince"] = a.clientSince[ipS]
	a.mu.RUnlock()
	out["behaviourSince"] = a.behaviourSince(ipS)

	var blocked int64
	db.QueryRowContext(ctx, `SELECT COUNT(*) FROM fw WHERE src=? AND action='block' AND ts>=?`, ipS, week).Scan(&blocked)
	out["blocked7d"] = blocked
	type blk struct {
		Dst   string `json:"dst"`
		Dport int    `json:"dport"`
		Rule  string `json:"rule"`
		N     int64  `json:"n"`
	}
	blks := []blk{}
	if rows, err := db.QueryContext(ctx, `SELECT dst, dport, rule, COUNT(*) n FROM fw WHERE src=? AND action='block' AND ts>=? GROUP BY dst, dport, rule ORDER BY n DESC LIMIT 10`, ipS, week); err == nil {
		for rows.Next() {
			var b blk
			rows.Scan(&b.Dst, &b.Dport, &b.Rule, &b.N)
			blks = append(blks, b)
		}
		rows.Close()
	}
	out["blocks"] = blks
	writeJSON(w, out)
}
