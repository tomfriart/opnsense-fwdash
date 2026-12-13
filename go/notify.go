package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

type NotifySettings struct {
	NtfyURL         string          `json:"ntfyUrl"`
	TgToken         string          `json:"tgToken"`
	TgChat          string          `json:"tgChat"`
	DiscordURL      string          `json:"discordUrl"`
	Rules           map[string]bool `json:"rules"`
	BwMbps          int             `json:"bwMbps"`
	BwMinutes       int             `json:"bwMinutes"`
	WgMinutes       int             `json:"wgMinutes"`
	QuietFrom       string          `json:"quietFrom"` // "23:00", empty = off
	QuietTo         string          `json:"quietTo"`
	QuietOff        bool            `json:"quietOff"` // quiet hours switched off
	KeepDays        int             `json:"keepDays"` // how long notifications are kept
	CertDays        int             `json:"certDays"` // warn this many days before a certificate expires
	SpikeTimes      float64         `json:"spikeTimes"`
	NewCountryScope string          `json:"newCountryScope"` // "iot" or "all"
	WeeklyDay       int             `json:"weeklyDay"`       // 0 = Sunday
	WeeklyHour      int             `json:"weeklyHour"`
	LoginMode       string          `json:"loginMode"` // "unusual" (default) or "all": which successful logins notify
}

func defaultNotify() NotifySettings {
	return NotifySettings{
		Rules: map[string]bool{
			"threat_high": true, "new_device": true, "client_bw": true,
			"wan_down": true, "block_spike": false, "wg_offline": false,
			"new_country": true, "config_change": true, "config_drift": true, "conn_lost": true, "firmware_update": true, "vulnerable": true,
			"crowdsec_ban": false, "weekly_summary": true,
			"login_failed": true, "login_success": false, "cert_expiry": true, "service_down": true,
			"dhcp_pool": true, "data_limit": true, "custom_rule": true,
			"zenarmor_threat": true, "zenarmor_down": true, "device_watch": true,
			"dns_bypass": true, "new_behaviour": true,
		},
		LoginMode: "unusual", NewCountryScope: "iot", WeeklyDay: 1, WeeklyHour: 9,
		BwMbps: 100, BwMinutes: 2, WgMinutes: 30, SpikeTimes: 3,
		QuietFrom: "23:00", QuietTo: "07:00", KeepDays: 7, CertDays: 14,
	}
}

var ruleTitles = map[string]string{
	"threat_high":     "High-severity threat",
	"new_device":      "New device joins the network",
	"client_bw":       "A client goes over the bandwidth limit",
	"wan_down":        "WAN goes down or packet loss above 5%",
	"block_spike":     "Spike in blocked connections",
	"wg_offline":      "WireGuard peer goes offline",
	"new_country":     "A device talks to a country it never contacted before",
	"config_change":   "The OPNsense configuration changes",
	"conn_lost":       "fwdash loses its connection to OPNsense or AdGuard, or was not running",
	"config_drift":    "Important settings change (IDS, firewall rules, port forwards, aliases, users, admin access, WireGuard)",
	"firmware_update": "An OPNsense update is available",
	"vulnerable":      "OPNsense or fwdash itself runs a package with a new known vulnerability (CVE)",
	"crowdsec_ban":    "CrowdSec bans an IP",
	"zenarmor_threat": "Zenarmor detects malware, phishing or similar (not parked or new domains)",
	"zenarmor_down":   "Zenarmor stops or goes into bypass mode",
	"device_watch":    "A watched device goes offline or comes back (bell in the device details)",
	"weekly_summary":  "Weekly summary",
	"login_failed":    "A login to OPNsense fails",
	"login_success":   "Someone logs in to OPNsense",
	"dns_bypass":      "A device skips your DNS (its own DNS server or encrypted DNS)",
	"new_behaviour":   "A device uses a network or service it never used before",
	"cert_expiry":     "A certificate is about to expire or its renewal failed",
	"service_down":    "An OPNsense service stops",
	"dhcp_pool":       "A DHCP pool is almost full (90%)",
	"data_limit":      "A device reaches 80% or 100% of its monthly data limit",
	"custom_rule":     "One of your own alert rules matches",
}

type Notifier struct {
	st       *Store
	hub      *Hub
	mu       sync.Mutex
	cfg      NotifySettings
	last     map[string]time.Time // cooldown per key
	bwSince  map[string]time.Time
	wanAlarm bool
}

func NewNotifier(st *Store, hub *Hub) *Notifier {
	n := &Notifier{st: st, hub: hub, cfg: defaultNotify(), last: map[string]time.Time{}, bwSince: map[string]time.Time{}}
	if v := st.Setting("notify"); v != "" {
		cfg := defaultNotify()
		if json.Unmarshal([]byte(v), &cfg) == nil {
			// rules added in later versions keep their default
			for k, on := range defaultNotify().Rules {
				if _, ok := cfg.Rules[k]; !ok {
					cfg.Rules[k] = on
				}
			}
			if cfg.KeepDays < 1 || cfg.KeepDays > 365 {
				cfg.KeepDays = 7
			}
			if cfg.CertDays < 1 {
				cfg.CertDays = 14
			}
			n.cfg = cfg
		}
	}
	st.SetNotifKeep(n.cfg.KeepDays)
	return n
}

func (n *Notifier) Settings() NotifySettings {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.cfg
}

func (n *Notifier) Save(cfg NotifySettings) error {
	if cfg.Rules == nil {
		cfg.Rules = map[string]bool{}
	}
	if cfg.BwMbps <= 0 {
		cfg.BwMbps = 100
	}
	if cfg.BwMinutes <= 0 {
		cfg.BwMinutes = 2
	}
	if cfg.WgMinutes <= 0 {
		cfg.WgMinutes = 30
	}
	if cfg.SpikeTimes < 1.5 {
		cfg.SpikeTimes = 3
	}
	if cfg.KeepDays < 1 || cfg.KeepDays > 365 {
		cfg.KeepDays = 7
	}
	if cfg.CertDays < 1 || cfg.CertDays > 365 {
		cfg.CertDays = 14
	}
	if !cfg.QuietOff {
		for _, v := range []string{cfg.QuietFrom, cfg.QuietTo} {
			if _, err := time.Parse("15:04", v); err != nil {
				return fmt.Errorf("quiet hours must be times like 23:00")
			}
		}
	}
	if cfg.NewCountryScope != "all" {
		cfg.NewCountryScope = "iot"
	}
	if cfg.LoginMode != "all" {
		cfg.LoginMode = "unusual"
	}
	if cfg.WeeklyDay < 0 || cfg.WeeklyDay > 6 {
		cfg.WeeklyDay = 1
	}
	if cfg.WeeklyHour < 0 || cfg.WeeklyHour > 23 {
		cfg.WeeklyHour = 9
	}
	if cfg.DiscordURL != "" && !validDiscord(cfg.DiscordURL) {
		return fmt.Errorf("Discord webhook must look like https://discord.com/api/webhooks/…")
	}
	if cfg.NtfyURL != "" && !validNtfy(cfg.NtfyURL) {
		return fmt.Errorf("ntfy URL must look like https://ntfy.sh/your-topic: a server and one topic name, nothing else")
	}
	b, _ := json.Marshal(cfg)
	if err := n.st.SetSetting("notify", string(b)); err != nil {
		return err
	}
	n.mu.Lock()
	n.cfg = cfg
	n.mu.Unlock()
	n.st.SetNotifKeep(cfg.KeepDays)
	return nil
}

func inQuiet(cfg NotifySettings, t time.Time) bool {
	if cfg.QuietOff {
		return false
	}
	from, err1 := time.Parse("15:04", cfg.QuietFrom)
	to, err2 := time.Parse("15:04", cfg.QuietTo)
	if err1 != nil || err2 != nil || cfg.QuietFrom == cfg.QuietTo {
		return false
	}
	m := t.Hour()*60 + t.Minute()
	f := from.Hour()*60 + from.Minute()
	e := to.Hour()*60 + to.Minute()
	if f < e {
		return m >= f && m < e
	}
	return m >= f || m < e
}

// Fire records and delivers a notification if its rule is on and the
// same key has not fired within the cooldown.
func (n *Notifier) Fire(rule, key, title, body string, urgent bool) {
	n.mu.Lock()
	cfg := n.cfg
	if !cfg.Rules[rule] {
		n.mu.Unlock()
		return
	}
	if t, ok := n.last[key]; ok && time.Since(t) < 30*time.Minute {
		n.mu.Unlock()
		return
	}
	// the in-memory cooldown is lost on restart: also check what was already sent
	if n.st.RecentlyNotified(rule, title, body, time.Now().Add(-repeatWindow(rule)).UnixMilli()) {
		n.last[key] = time.Now()
		n.mu.Unlock()
		return
	}
	n.last[key] = time.Now()
	if len(n.last) > 5000 {
		for k, t := range n.last {
			if time.Since(t) > time.Hour {
				delete(n.last, k)
			}
		}
	}
	n.mu.Unlock()

	nt := Notification{TS: time.Now().UnixMilli(), Kind: rule, Title: title, Body: body}
	if !inQuiet(cfg, time.Now()) || urgent {
		nt.Sent = n.deliver(cfg, title, body, urgent)
	} else {
		nt.Sent = "quiet hours"
	}
	nt.ID = n.st.AddNotification(nt)
	n.hub.Send("notify", nt)
}

func (n *Notifier) deliver(cfg NotifySettings, title, body string, urgent bool) string {
	var sent []string
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if cfg.NtfyURL != "" {
		req, _ := http.NewRequestWithContext(ctx, "POST", cfg.NtfyURL, strings.NewReader(body))
		req.Header.Set("Title", title)
		req.Header.Set("Tags", "shield")
		if urgent {
			req.Header.Set("Priority", "high")
		}
		if resp, err := http.DefaultClient.Do(req); err != nil {
			log.Printf("ntfy: request failed") // the topic URL can be a secret: not logged
		} else {
			resp.Body.Close()
			if resp.StatusCode < 300 {
				sent = append(sent, "ntfy")
			} else {
				log.Printf("ntfy: HTTP %d", resp.StatusCode)
			}
		}
	}
	if cfg.TgToken != "" && cfg.TgChat != "" {
		// Telegram refuses messages over 4096 characters
		payload, _ := json.Marshal(map[string]string{"chat_id": cfg.TgChat, "text": clip(title+"\n"+body, 4000)})
		req, _ := http.NewRequestWithContext(ctx, "POST", "https://api.telegram.org/bot"+cfg.TgToken+"/sendMessage", bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		if resp, err := http.DefaultClient.Do(req); err != nil {
			log.Printf("telegram: request failed")
		} else {
			resp.Body.Close()
			if resp.StatusCode < 300 {
				sent = append(sent, "Telegram")
			} else {
				log.Printf("telegram: HTTP %d", resp.StatusCode)
			}
		}
	}
	if cfg.DiscordURL != "" {
		color := 0x38bdf8
		if urgent {
			color = 0xf43f5e
		}
		payload, _ := json.Marshal(map[string]any{
			"username": "fwdash",
			// Discord's limits: 256 characters for the title, 4096 for the text
			"embeds": []map[string]any{{"title": clip(title, 250), "description": clip(body, 4000), "color": color, "timestamp": time.Now().UTC().Format(time.RFC3339)}},
			// never ping @everyone or roles from alert text
			"allowed_mentions": map[string]any{"parse": []string{}},
		})
		req, _ := http.NewRequestWithContext(ctx, "POST", cfg.DiscordURL, bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		if resp, err := http.DefaultClient.Do(req); err != nil {
			log.Printf("discord: request failed") // the URL is a secret: not logged
		} else {
			resp.Body.Close()
			if resp.StatusCode < 300 {
				sent = append(sent, "Discord")
			} else {
				log.Printf("discord: HTTP %d", resp.StatusCode)
			}
		}
	}
	if len(sent) == 0 {
		return "not sent"
	}
	return strings.Join(sent, " + ")
}

// FireOnce fires at most once for this key, also across restarts (the key is
// stored), e.g. one data-limit alert per device and month: put the period in the key.
func (n *Notifier) FireOnce(rule, key, title, body string, urgent bool) {
	if n.st.Setting("once:"+key) != "" {
		return
	}
	n.st.SetSetting("once:"+key, strconv.FormatInt(time.Now().UnixMilli(), 10))
	n.Fire(rule, key, title, body, urgent)
}

// Test sends a test message regardless of rules and quiet hours.
func (n *Notifier) Test() string {
	return n.deliver(n.Settings(), "fwdash test", "Notifications from fwdash are working.", false)
}

// TestFirmware sends a sample of the OPNsense update alert, urgent like a real one.
func (n *Notifier) TestFirmware() string {
	fw := Firmware{Message: "TEST — There are 2 updates available, total download size is 61.2MiB.", UpdateReboots: true,
		Packages: []FwPkg{{Name: "opnsense", Kind: "upgrade", From: "26.7.10_2", To: "26.7.11"}, {Name: "openssl", Kind: "upgrade", From: "3.5.10", To: "3.5.11"}}}
	return n.deliver(n.Settings(), "[TEST] OPNsense update available (now 26.7.10)", fw.UpdateText()+"\nThis is a sample; nothing happened.", true)
}

// TestZenarmor sends a sample of the Zenarmor threat alert, urgent like a real one.
func (n *Notifier) TestZenarmor() string {
	return n.deliver(n.Settings(), "[TEST] Zenarmor: threat detected",
		"TEST — Malware/Virus +2, Phishing +1. 2 blocked. Open Zenarmor → Reports → Security to see which device. This is a sample; nothing happened.", true)
}

// TestThreat sends a sample of the high-severity threat alert, urgent like a
// real one, so you can see how it looks on your phone. The address is a
// documentation range (203.0.113.0/24) that never exists on the internet.
func (n *Notifier) TestThreat() string {
	return n.deliver(n.Settings(), "[TEST] High-severity threat",
		"TEST — ET SCAN Suspicious inbound to MSSQL port 1433 from 203.0.113.66 (XX) to 192.168.1.10. This is a sample; nothing happened.", true)
}

// ---------- checks called by the collectors ----------

func (a *App) checkBandwidth(talkers []Talker) {
	cfg := a.notif.Settings()
	limit := int64(cfg.BwMbps) * 1_000_000
	now := time.Now()
	n := a.notif
	n.mu.Lock()
	over := map[string]bool{}
	var fire []Talker
	for _, t := range talkers {
		if t.Down+t.Up < limit {
			continue
		}
		over[t.IP] = true
		since, ok := n.bwSince[t.IP]
		if !ok {
			n.bwSince[t.IP] = now
			continue
		}
		if now.Sub(since) >= time.Duration(cfg.BwMinutes)*time.Minute {
			fire = append(fire, t)
		}
	}
	for ip := range n.bwSince {
		if !over[ip] {
			delete(n.bwSince, ip)
		}
	}
	n.mu.Unlock()
	for _, t := range fire {
		name := t.Name
		if name == "" {
			name = t.IP
		}
		n.Fire("client_bw", "bw:"+t.IP, "Bandwidth: "+name,
			fmt.Sprintf("%s (%s) is using %.0f Mbps down / %.0f Mbps up for over %d min (limit %d)",
				name, t.IP, float64(t.Down)/1e6, float64(t.Up)/1e6, cfg.BwMinutes, cfg.BwMbps), false)
	}
}

func (a *App) checkWAN(gws []Gateway) {
	bad := ""
	for _, g := range gws {
		if !strings.Contains(strings.ToUpper(g.Name), "WAN") || g.Delay < 0 {
			continue // skip non-WAN and unmonitored gateways
		}
		if !g.Online {
			bad = g.Name + " is down"
		} else if g.Loss > 5 {
			bad = fmt.Sprintf("%s has %.0f%% packet loss", g.Name, g.Loss)
		}
	}
	n := a.notif
	n.mu.Lock()
	was := n.wanAlarm
	n.wanAlarm = bad != ""
	n.mu.Unlock()
	if bad != "" && !was {
		n.Fire("wan_down", "wan", "WAN problem", bad, true)
	}
}

func (a *App) checkWG(old, cur []WGPeer) {
	if len(old) == 0 {
		return
	}
	limit := int64(a.notif.Settings().WgMinutes) * 60
	prev := map[string]WGPeer{}
	for _, p := range old {
		prev[p.Tunnel+"/"+p.Name] = p
	}
	for _, p := range cur {
		o, ok := prev[p.Tunnel+"/"+p.Name]
		if !ok {
			continue
		}
		wasUp := o.HSAge >= 0 && o.HSAge < limit
		isUp := p.HSAge >= 0 && p.HSAge < limit
		if wasUp && !isUp && !a.wgQuiet(p.Tunnel, p.Name) {
			a.notif.Fire("wg_offline", "wg:"+p.Tunnel+"/"+p.Name, "WireGuard peer offline",
				p.Name+" ("+p.Tunnel+") has had no handshake for "+strconv.FormatInt(limit/60, 10)+" min", false)
		}
	}
}

func (a *App) checkBlockSpike(blocks int64, avg float64) {
	times := a.notif.Settings().SpikeTimes
	if avg >= 20 && float64(blocks) > avg*times && blocks > 100 {
		a.notif.Fire("block_spike", "spike", "Spike in blocked connections",
			fmt.Sprintf("%d blocks in the last minute (usual: about %.0f)", blocks, avg), false)
	}
}

func validDiscord(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" {
		return false
	}
	switch u.Host {
	case "discord.com", "discordapp.com", "canary.discord.com", "ptb.discord.com":
	default:
		return false
	}
	return strings.HasPrefix(u.Path, "/api/webhooks/")
}

// clip shortens s to at most n characters (not bytes, so a character is
// never cut in half), ending with "…".
func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}

// repeatWindow is how long an identical notification is not sent again.
func repeatWindow(rule string) time.Duration {
	switch rule {
	case "cert_expiry", "firmware_update", "vulnerable", "dhcp_pool":
		return 24 * time.Hour
	}
	return 30 * time.Minute
}

var ntfyTopic = regexp.MustCompile(`^/[A-Za-z0-9_-]{1,64}$`)

// validNtfy accepts only a topic URL (server + one topic name), so the
// setting cannot be used to make fwdash post to arbitrary pages, and refuses
// addresses of the container itself and cloud metadata services.
func validNtfy(s string) bool {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || !ntfyTopic.MatchString(u.Path) {
		return false
	}
	h := strings.ToLower(u.Hostname())
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return false
	}
	if ip := net.ParseIP(h); ip != nil && (ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast()) {
		return false
	}
	return true
}
