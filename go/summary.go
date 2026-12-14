package main

// The weekly summary.

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func (a *App) checkWeekly(ctx context.Context) error {
	cfg := a.notif.Settings()
	if !cfg.Rules["weekly_summary"] {
		return nil
	}
	now := time.Now()
	if int(now.Weekday()) != cfg.WeeklyDay || now.Hour() < cfg.WeeklyHour {
		return nil
	}
	last, _ := strconv.ParseInt(a.st.Setting("lastWeekly"), 10, 64)
	if now.Sub(time.UnixMilli(last)) < 6*24*time.Hour {
		return nil
	}
	a.st.SetSetting("lastWeekly", strconv.FormatInt(now.UnixMilli(), 10))
	title, body := a.Summary(ctx, 7*24*time.Hour)
	a.notif.Fire("weekly_summary", "weekly:"+now.Format("2006-01-02"), title, body, false)
	return nil
}

// Summary builds a plain-text report over the given period.
func (a *App) Summary(ctx context.Context, d time.Duration) (string, string) {
	db := a.st.db
	since := time.Now().Add(-d).UnixMilli()
	var b strings.Builder
	var wanIn, wanOut, blocks, passes, threats, high int64
	db.QueryRowContext(ctx, `SELECT COALESCE(SUM(bin),0), COALESCE(SUM(bout),0) FROM traffic WHERE ts>=? AND iface='WAN'`, since).Scan(&wanIn, &wanOut)
	db.QueryRowContext(ctx, `SELECT COALESCE(SUM(action='block'),0), COALESCE(SUM(action='pass'),0) FROM fw WHERE ts>=?`, since).Scan(&blocks, &passes)
	db.QueryRowContext(ctx, `SELECT COALESCE(SUM(sev<>'Low'),0), COALESCE(SUM(sev='High'),0) FROM alerts WHERE ts>=?`+a.mutedSQL(), since).Scan(&threats, &high)
	fmt.Fprintf(&b, "Internet: %s down, %s up\n", fmtBytes(wanIn), fmtBytes(wanOut))
	fmt.Fprintf(&b, "Firewall: %s blocked, %s allowed (logged rules)\n", fmtNum(blocks), fmtNum(passes))
	fmt.Fprintf(&b, "Threats: %s medium/high (%s high)\n", fmtNum(threats), fmtNum(high))

	names := a.displayNames()
	a.mu.RLock()
	cs := a.crowdsec
	a.mu.RUnlock()
	if rows, err := db.QueryContext(ctx, `SELECT ip, SUM(down+up) n FROM clients WHERE ts>=? GROUP BY ip ORDER BY n DESC LIMIT 5`, since); err == nil {
		var parts []string
		for rows.Next() {
			var ip string
			var n int64
			rows.Scan(&ip, &n)
			nm := names[ip]
			if nm == "" {
				nm = ip
			}
			parts = append(parts, nm+" "+fmtBytes(n))
		}
		rows.Close()
		if len(parts) > 0 {
			b.WriteString("Top devices: " + strings.Join(parts, ", ") + "\n")
		}
	}
	if rows, err := db.QueryContext(ctx, `SELECT cc, COUNT(*) n FROM fw WHERE ts>=? AND action='block' AND cc<>'' AND cc<>'LAN' GROUP BY cc ORDER BY n DESC LIMIT 5`, since); err == nil {
		var parts []string
		for rows.Next() {
			var cc string
			var n int64
			rows.Scan(&cc, &n)
			parts = append(parts, fmt.Sprintf("%s %d", cc, n))
		}
		rows.Close()
		if len(parts) > 0 {
			b.WriteString("Most blocked countries: " + strings.Join(parts, ", ") + "\n")
		}
	}
	var newDev int64
	db.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices WHERE first_seen>=?`, since).Scan(&newDev)
	fmt.Fprintf(&b, "New devices: %d\n", newDev)
	if cs.Updated > 0 {
		fmt.Fprintf(&b, "CrowdSec: %d active local bans, community blocklist %s IPs\n", len(cs.Bans), fmtNum(int64(cs.Community+cs.Community6)))
	}
	title := "fwdash weekly summary"
	if d < 7*24*time.Hour {
		title = "fwdash summary"
	}
	return title, strings.TrimSpace(b.String())
}

func (a *App) handleSummary(w http.ResponseWriter, r *http.Request) {
	dur, _ := rangeOf(r.URL.Query().Get("range"))
	title, body := a.Summary(r.Context(), dur)
	if r.Method == "POST" {
		sent := a.notif.deliver(a.notif.Settings(), title, body, false)
		writeJSON(w, map[string]string{"title": title, "body": body, "sent": sent})
		return
	}
	writeJSON(w, map[string]string{"title": title, "body": body})
}
