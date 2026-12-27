package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

type NotifySettings struct {
	TeamsURL        string          `json:"teamsUrl"` // Teams channel webhook (Workflows or Incoming Webhook)
	NtfyURL         string          `json:"ntfyUrl"`
	NtfyToken       string          `json:"ntfyToken"` // access token, for a server that asks for one
	FwdashURL       string          `json:"fwdashUrl"` // where a phone opens fwdash, for the buttons in ntfy; empty = no buttons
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

	buttons string // of the message being sent now (acts.go)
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
			"dns_bypass": true, "new_behaviour": true, "self_vuln": true, "quarantine": true,
			"fwdash_login": true,
		},
		LoginMode: "unusual", NewCountryScope: "iot", WeeklyDay: 1, WeeklyHour: 9,
		BwMbps: 100, BwMinutes: 2, WgMinutes: 30, SpikeTimes: 3,
		QuietFrom: "23:00", QuietTo: "07:00", KeepDays: 7, CertDays: 14,
	}
}

var ruleTitles = map[string]string{
	"threat_high":     "High-severity threat",
	"new_device":      "New device joins the network",
	"quarantine":      "A new device is held back and waits for your approval",
	"client_bw":       "A client goes over the bandwidth limit",
	"wan_down":        "An internet link goes down, loses over 5% of its packets, or is back",
	"block_spike":     "Spike in blocked connections",
	"wg_offline":      "WireGuard peer goes offline",
	"new_country":     "A device talks to a country it never contacted before",
	"config_change":   "The OPNsense configuration changes",
	"conn_lost":       "fwdash loses its connection to OPNsense or AdGuard, or was not running",
	"config_drift":    "Important settings change (IDS, firewall rules, port forwards, aliases, users, admin access, WireGuard)",
	"firmware_update": "An OPNsense update is available",
	"vulnerable":      "OPNsense runs a package with a new known vulnerability (CVE)",
	"self_vuln":       "fwdash itself has a known vulnerability (its Go version, Go modules or image packages, checked daily at OSV.dev)",
	"crowdsec_ban":    "CrowdSec bans an IP",
	"zenarmor_threat": "Zenarmor detects malware, phishing or similar (not parked or new domains)",
	"zenarmor_down":   "Zenarmor stops or goes into bypass mode",
	"device_watch":    "A watched device goes offline or comes back (bell in the device details)",
	"weekly_summary":  "Weekly summary",
	"login_failed":    "A login to OPNsense fails",
	"login_success":   "Someone logs in to OPNsense",
	"fwdash_login":    "Someone types five wrong passwords for fwdash itself",
	"dns_bypass":      "A device skips your DNS (its own DNS server or encrypted DNS)",
	"new_behaviour":   "A device uses a network or service it never used before",
	"cert_expiry":     "A certificate on OPNsense, or the one of fwdash itself, is about to expire or its renewal failed",
	"service_down":    "An OPNsense service stops",
	"dhcp_pool":       "A DHCP pool is almost full (90%)",
	"data_limit":      "A device reaches 80% or 100% of its monthly data limit",
	"custom_rule":     "One of your own alert rules matches",
}

type Notifier struct {
	st      *Store
	hub     *Hub
	mu      sync.Mutex
	cfg     NotifySettings
	last    map[string]time.Time // cooldown per key
	bwSince map[string]time.Time
	wake    chan struct{}     // tells Run that there is work
	taken   sync.Map          // jobs a channel took and the database could not note: outKey -> created
	hostOK  func(string) bool // the names fwdash answers to (guard.go)
}

func NewNotifier(st *Store, hub *Hub) *Notifier {
	n := &Notifier{st: st, hub: hub, cfg: defaultNotify(), last: map[string]time.Time{}, bwSince: map[string]time.Time{},
		wake: make(chan struct{}, 1)}
	if v := st.Setting("notify"); v != "" {
		cfg := defaultNotify()
		if json.Unmarshal([]byte(v), &cfg) == nil {
			// rules added in later versions keep their default; rules this version does not
			// have are dropped
			for k, on := range defaultNotify().Rules {
				if _, ok := cfg.Rules[k]; !ok {
					cfg.Rules[k] = on
				}
			}
			for k := range cfg.Rules {
				if _, ok := ruleTitles[k]; !ok {
					delete(cfg.Rules, k)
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
	for k := range cfg.Rules {
		if _, ok := ruleTitles[k]; !ok {
			delete(cfg.Rules, k)
		}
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
	cfg.TeamsURL = strings.TrimSpace(cfg.TeamsURL)
	if cfg.TeamsURL != "" {
		u, err := url.Parse(cfg.TeamsURL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("the Teams webhook URL must be an https:// URL")
		}
	}
	cfg.NtfyURL, cfg.DiscordURL = strings.TrimSpace(cfg.NtfyURL), strings.TrimSpace(cfg.DiscordURL)
	cfg.TgToken, cfg.TgChat = strings.TrimSpace(cfg.TgToken), strings.TrimSpace(cfg.TgChat)
	if cfg.DiscordURL != "" && !validDiscord(cfg.DiscordURL) {
		return fmt.Errorf("the Discord webhook must look like https://discord.com/api/webhooks/…")
	}
	if cfg.NtfyURL != "" && !validNtfy(cfg.NtfyURL) {
		return fmt.Errorf("the ntfy address must look like https://ntfy.sh/your-topic: a server and one topic name, nothing else")
	}
	if cfg.NtfyToken = strings.TrimSpace(cfg.NtfyToken); cfg.NtfyURL == "" {
		cfg.NtfyToken = "" // of no use without its server
	}
	if cfg.NtfyToken != "" && !ntfyToken.MatchString(cfg.NtfyToken) {
		return fmt.Errorf("the ntfy token must look like tk_…, as ntfy shows it")
	}
	var err error
	if cfg.FwdashURL, err = cleanFwdashURL(cfg.FwdashURL); err != nil {
		return err
	}
	if cfg.FwdashURL != "" && n.hostOK != nil {
		if u, _ := url.Parse(cfg.FwdashURL); !n.hostOK(u.Host) {
			return fmt.Errorf("fwdash does not answer to the name %s: add it to ALLOWED_HOSTS in docker-compose.yml, or use its IP address", u.Hostname())
		}
	}
	if cfg.TgToken != "" && !tgToken.MatchString(cfg.TgToken) {
		return fmt.Errorf("the Telegram bot token must look like 123456789:AAF…, as BotFather shows it")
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

// Fire records a notification and hands it to Run for delivery, if its rule is on and
// the same key has not fired within the cooldown. It does not wait for the channels.
func (n *Notifier) Fire(rule, key, title, body string, urgent bool, acts ...Act) {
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
	switch {
	case inQuiet(cfg, time.Now()) && !urgent:
		nt.Sent = "quiet hours"
		nt.ID = n.st.AddNotification(nt)
	case len(channelsOf(cfg)) == 0:
		nt.Sent = sentFailed
		nt.ID = n.st.AddNotification(nt)
	default:
		nt.Sent = sentQueued
		var err error
		if nt.ID, err = n.st.QueueNotification(nt, urgent, channelsOf(cfg), acts...); err != nil {
			log.Printf("notifications: %v", err)
			go n.deliver(cfg, title, body, urgent) // no database: send it once, now
			break
		}
		select {
		case n.wake <- struct{}{}:
		default: // Run knows already
		}
	}
	n.hub.Send("notify", nt)
}

// deliver sends a message once to every channel, now, and waits for the answers: for the
// test buttons.
func (n *Notifier) deliver(cfg NotifySettings, title, body string, urgent bool) string {
	names := channelsOf(cfg)
	errs := make([]error, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Go(func() { errs[i] = send(context.Background(), cfg, name, title, body, urgent) })
	}
	wg.Wait()
	var sent, failed []string
	for i, name := range names {
		if errs[i] != nil {
			log.Printf("%s: %v", name, errs[i])
			failed = append(failed, name)
		} else {
			sent = append(sent, name)
		}
	}
	return sentText(sent, nil, failed)
}

// FireOnce fires at most once for this key, also across restarts (the key is
// stored), e.g. one alert per device and month: put the period in the key.
func (n *Notifier) FireOnce(rule, key, title, body string, urgent bool) {
	if n.st.Setting("once:"+key) != "" {
		return
	}
	n.st.SetSetting("once:"+key, strconv.FormatInt(time.Now().UnixMilli(), 10))
	n.Fire(rule, key, title, body, urgent)
}

// Test sends a test message regardless of rules and quiet hours.
func (n *Notifier) Test() string {
	cfg, text := n.Settings(), "Notifications from fwdash are working."
	if n.hasButtons() {
		cfg.buttons = n.buttons(cfg, []Act{{Kind: "test", Label: "Try this button"}})
		text += " In ntfy this one has a button that changes nothing: when it works, the notification goes away."
	}
	return n.deliver(cfg, "fwdash test", text, false)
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

// repeatWindow is how long an identical notification is not sent again.
func repeatWindow(rule string) time.Duration {
	switch rule {
	case "cert_expiry", "firmware_update", "vulnerable", "dhcp_pool":
		return 24 * time.Hour
	}
	return 30 * time.Minute
}
