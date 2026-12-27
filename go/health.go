package main

// Firewall health and gateway quality, kept per minute for the gateway chart.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

func (a *App) pollHealth(ctx context.Context) error {
	var gwRaw json.RawMessage
	if err := a.opn.Get(ctx, "/api/routes/gateway/status", &gwRaw); err != nil {
		return err
	}
	gws, _ := ParseGateways(gwRaw)
	a.accGateways(gws)
	var res struct {
		Memory struct {
			Total string `json:"total"`
			Used  int64  `json:"used"`
		} `json:"memory"`
	}
	a.opn.Get(ctx, "/api/diagnostics/system/system_resources", &res)
	var tm struct {
		Uptime string `json:"uptime"`
		Load   string `json:"loadavg"`
	}
	a.opn.Get(ctx, "/api/diagnostics/system/system_time", &tm)
	var pf struct {
		Info struct {
			ST struct {
				Cur struct {
					Total int64 `json:"total"`
				} `json:"current-entries"`
			} `json:"state-table"`
		} `json:"info"`
	}
	a.opn.Get(ctx, "/api/diagnostics/firewall/pf_statistics/info", &pf)

	a.mu.Lock()
	if a.health.Version == "" || time.Now().Minute() == 0 {
		var si struct {
			Versions []string `json:"versions"`
		}
		a.mu.Unlock()
		if a.opn.Get(ctx, "/api/diagnostics/system/system_information", &si) == nil && len(si.Versions) > 0 {
			a.mu.Lock()
			a.health.Version = strings.TrimSuffix(si.Versions[0], "-amd64")
		} else {
			a.mu.Lock()
		}
	}
	a.health.Gateways = gws
	if tot := atoi64(res.Memory.Total); tot > 0 {
		a.health.MemPct = float64(res.Memory.Used) * 100 / float64(tot)
	}
	a.health.Uptime, a.health.Load = tm.Uptime, tm.Load
	a.health.States = pf.Info.ST.Cur.Total
	a.health.Updated = time.Now().UnixMilli()
	h := a.health
	a.mu.Unlock()
	a.hub.Send("health", h)
	a.checkWAN(wanGateways(gws))
	return nil
}

// ---------- gateway history (per minute) ----------

type gwAcc struct {
	delay, loss float64
	nd, nl      int // samples with a delay (gateway up and measured), with a loss
	down        int
}

// minute gives the averages, -1 for "not measured".
func (g *gwAcc) minute() (delay, loss float64) {
	delay, loss = -1, -1
	if g.nd > 0 {
		delay = g.delay / float64(g.nd)
	}
	if g.nl > 0 {
		loss = g.loss / float64(g.nl)
	}
	return
}

func (a *App) accGateways(gws []Gateway) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, g := range gws {
		acc := a.gwMin[g.Name]
		if acc == nil {
			acc = &gwAcc{}
			a.gwMin[g.Name] = acc
		}
		if g.Delay >= 0 && g.Online { // a gateway that is down reports 0 ms
			acc.delay += g.Delay
			acc.nd++
		}
		if g.Loss >= 0 {
			acc.loss += g.Loss
			acc.nl++
		}
		if !g.Online {
			acc.down++
		}
	}
}

func (a *App) handleGW(w http.ResponseWriter, r *http.Request) {
	dur, bucket := rangeOf(r.URL.Query().Get("range"))
	since := time.Now().Add(-dur).UnixMilli()
	b := bucket * 1000
	rows, err := a.st.db.QueryContext(r.Context(), `SELECT (ts/?)*? t, name, AVG(CASE WHEN delay>=0 THEN delay END), AVG(CASE WHEN loss>=0 THEN loss END), SUM(down>0)
		FROM gw WHERE ts>=? GROUP BY t, name ORDER BY t`, b, b, since)
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	type pt struct {
		TS    int64    `json:"ts"`
		Delay *float64 `json:"delay"`
		Loss  *float64 `json:"loss"`
		Down  int64    `json:"down"`
	}
	series := map[string][]pt{}
	for rows.Next() {
		var p pt
		var name string
		rows.Scan(&p.TS, &name, &p.Delay, &p.Loss, &p.Down)
		series[name] = append(series[name], p)
	}
	writeJSON(w, map[string]any{"from": since, "bucket": bucket, "series": series})
}
