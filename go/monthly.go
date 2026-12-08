package main

// Monthly data use per device, and limits.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"time"
)

func (a *App) handleMonthly(w http.ResponseWriter, r *http.Request) {
	month := r.URL.Query().Get("month")
	start, err := time.ParseInLocation("2006-01", month, time.Local)
	if err != nil {
		now := time.Now()
		start = time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.Local)
	}
	end := start.AddDate(0, 1, 0)
	rows, err := a.st.db.QueryContext(r.Context(), `SELECT ip, SUM(down), SUM(up) FROM client_daily WHERE day>=? AND day<? GROUP BY ip ORDER BY SUM(down)+SUM(up) DESC`,
		start.Format("2006-01-02"), end.Format("2006-01-02"))
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	names := a.displayNames()
	type row struct {
		IP    string  `json:"ip"`
		Name  string  `json:"name"`
		Down  int64   `json:"down"`
		Up    int64   `json:"up"`
		Limit float64 `json:"limit"`
	}
	a.mu.RLock()
	limits := map[string]float64{}
	for k, v := range a.more.Limits {
		limits[k] = v
	}
	a.mu.RUnlock()
	out := []row{}
	for rows.Next() {
		var x row
		rows.Scan(&x.IP, &x.Down, &x.Up)
		x.Name, x.Limit = names[x.IP], limits[x.IP]
		out = append(out, x)
	}
	var first string
	a.st.db.QueryRowContext(r.Context(), `SELECT MIN(day) FROM client_daily`).Scan(&first)
	writeJSON(w, map[string]any{"month": start.Format("2006-01"), "rows": out, "since": first})
}

func (a *App) handleLimit(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		IP string  `json:"ip"`
		GB float64 `json:"gb"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil || net.ParseIP(req.IP) == nil || req.GB < 0 || req.GB > 1e6 {
		jsonErr(w, 400, "give an IP and a limit in GB (0 removes it)")
		return
	}
	a.mu.Lock()
	if req.GB == 0 {
		delete(a.more.Limits, req.IP)
	} else {
		a.more.Limits[req.IP] = req.GB
	}
	b, _ := json.Marshal(a.more.Limits)
	a.mu.Unlock()
	a.st.SetSetting("limits", string(b))
	a.sendMore("limits")
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *App) checkLimits(ctx context.Context) error {
	a.mu.RLock()
	limits := map[string]float64{}
	for k, v := range a.more.Limits {
		limits[k] = v
	}
	a.mu.RUnlock()
	if len(limits) == 0 {
		return nil
	}
	now := time.Now()
	month := now.Format("2006-01")
	start := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.Local).Format("2006-01-02")
	names := a.displayNames()
	for ip, gb := range limits {
		var used int64
		a.st.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(down+up),0) FROM client_daily WHERE ip=? AND day>=?`, ip, start).Scan(&used)
		name := names[ip]
		if name == "" {
			name = ip
		}
		pct := float64(used) / (gb * 1e9) * 100
		for _, step := range []float64{80, 100} {
			if pct >= step {
				// the key includes the month, so each step fires once per month
				a.notif.FireOnce("data_limit", fmt.Sprintf("limit:%s:%s:%.0f", ip, month, step), fmt.Sprintf("%s used %.0f%% of its monthly data", name, step),
					fmt.Sprintf("%s (%s) has used %s of its %.0f GB limit this month", name, ip, fmtBytes(used), gb), false)
			}
		}
	}
	return nil
}
