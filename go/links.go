package main

// Connection watch: a notification when fwdash cannot reach OPNsense (the API
// or the live firewall log) or AdGuard for 5 minutes, and another when it is
// back. A heartbeat in the database also tells, after a restart, how long
// fwdash itself was not running, since it cannot report its own outage live.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

const linkGrace = 5 * time.Minute

type linkState struct {
	failSince int64
	lastErr   string
	notified  bool
}

// Pollers whose result says whether a connection works.
// (Each AdGuard Home server is its own link: everyLink in app.go.)
var linkPollers = map[string]string{"health": "OPNsense"}

const linkStream = "the OPNsense firewall log"

func (a *App) linkResult(name string, err error) {
	now := time.Now().UnixMilli()
	if name == linkPollers["health"] {
		a.mu.Lock()
		a.apiWhy = apiProblem(err, a.opn.base) // the page shows it at the top
		if err == nil {
			a.apiSince = 0
		} else if a.apiSince == 0 {
			a.apiSince = now
		}
		a.mu.Unlock()
	}
	a.linkMu.Lock()
	if a.links == nil {
		a.links = map[string]*linkState{}
	}
	l := a.links[name]
	if l == nil {
		l = &linkState{}
		a.links[name] = l
	}
	if err != nil {
		if l.failSince == 0 {
			l.failSince = now
		}
		l.lastErr = err.Error()
		if name == linkPollers["health"] {
			l.lastErr = upperFirst(apiProblem(err, a.opn.base)) + "."
		}
		if len(l.lastErr) > 160 {
			l.lastErr = l.lastErr[:160] + "…"
		}
		a.linkMu.Unlock()
		return
	}
	since, was := l.failSince, l.notified
	l.failSince, l.notified, l.lastErr = 0, false, ""
	if name == "OPNsense" { // links on the firewall itself get a fresh grace time, so they aren't reported right after it returns
		for n, o := range a.links {
			if a.onFirewall(n) && o.failSince != 0 && !o.notified {
				o.failSince = now
			}
		}
	}
	a.linkMu.Unlock()
	if was {
		a.notif.Fire("conn_lost", "link:"+name+":ok:"+strconv.FormatInt(since, 10), "fwdash reconnected to "+name,
			"It was unreachable for "+humanDur(time.Duration(now-since)*time.Millisecond)+".", false)
	}
}

// checkLinks sends the "lost connection" notifications. When OPNsense itself
// is unreachable, the firewall log is not reported separately.
func (a *App) checkLinks(now time.Time) {
	type fire struct{ key, title, body string }
	var out []fire
	a.linkMu.Lock()
	apiDown := false
	if l := a.links["OPNsense"]; l != nil && l.failSince != 0 {
		apiDown = true
	}
	for name, l := range a.links {
		if l.failSince == 0 || l.notified || now.Sub(time.UnixMilli(l.failSince)) < linkGrace {
			continue
		}
		if apiDown && a.onFirewall(name) {
			continue // the firewall is down: that one notice is enough
		}
		l.notified = true
		out = append(out, fire{"link:" + name + ":" + strconv.FormatInt(l.failSince, 10), "fwdash lost its connection to " + name,
			"Since " + sinceFmt(time.UnixMilli(l.failSince), now) + ". " + l.lastErr})
	}
	a.linkMu.Unlock()
	for _, f := range out {
		a.notif.Fire("conn_lost", f.key, f.title, f.body, true)
	}
}

func sinceFmt(t, now time.Time) string {
	if t.YearDay() != now.YearDay() || t.Year() != now.Year() {
		return t.Format("2 Jan 15:04")
	}
	return t.Format("15:04")
}

func humanDur(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "less than a minute"
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh %02dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%d days", int(d.Hours()/24))
}

// downtimeNote is the message after a restart, or "" when the gap was short.
func downtimeNote(lastBeat, now int64) (title, body string) {
	if lastBeat == 0 || now-lastBeat < linkGrace.Milliseconds() {
		return "", ""
	}
	from, to := time.UnixMilli(lastBeat), time.UnixMilli(now)
	f := "15:04"
	if from.YearDay() != to.YearDay() || from.Year() != to.Year() {
		f = "2 Jan 15:04"
	}
	return "fwdash was not running", fmt.Sprintf("From %s to %s (%s). Nothing was monitored in that time.",
		from.Format(f), to.Format(f), humanDur(to.Sub(from)))
}

func (a *App) watchLinks(ctx context.Context) {
	last, _ := strconv.ParseInt(a.st.Setting("heartbeat"), 10, 64)
	if t, b := downtimeNote(last, time.Now().UnixMilli()); t != "" {
		a.notif.Fire("conn_lost", "down:"+strconv.FormatInt(last, 10), t, b, true)
	}
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	beat := time.Time{}
	for {
		now := time.Now()
		if now.Sub(beat) >= time.Minute {
			a.st.SetSetting("heartbeat", strconv.FormatInt(now.UnixMilli(), 10))
			beat = now
		}
		a.mu.RLock()
		up, known := a.streams["firewall"]
		a.mu.RUnlock()
		if known {
			var err error
			if !up {
				err = errors.New("The live log stream is disconnected.")
			}
			a.linkResult(linkStream, err)
		}
		a.checkLinks(now)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// onFirewall: a link that fails whenever the firewall itself is down: its log
// stream, and AdGuard Home when it runs on the same host.
func (a *App) onFirewall(name string) bool {
	if name == linkStream {
		return true
	}
	for _, s := range a.ags {
		if s.link == name {
			return a.opn != nil && s.c.Host() == a.opn.Host()
		}
	}
	return false
}

// apiProblem turns a failed request into a sentence for the page.
func apiProblem(err error, base string) string {
	if err == nil {
		return ""
	}
	hp := strings.TrimPrefix(strings.TrimPrefix(base, "https://"), "http://")
	s := err.Error()
	has := func(parts ...string) bool {
		return slices.ContainsFunc(parts, func(p string) bool { return strings.Contains(s, p) })
	}
	switch {
	case has("connection refused", "actively refused"):
		return hp + " refuses connections: the port of the OPNsense web page may have changed"
	case has("pinned"):
		return "the certificate of OPNsense changed: check it, then update OPNSENSE_TLS_FINGERPRINT"
	case has("x509", "certificate"):
		return "the certificate of OPNsense is not trusted: set OPNSENSE_TLS_FINGERPRINT"
	case has("no route", "unreachable"):
		return "no route from the Docker host to " + hp
	case has("HTTP 401"):
		return "OPNsense does not accept the API key (HTTP 401): it was removed, or the secret is wrong"
	case has("HTTP 403"):
		return "OPNsense refuses (HTTP 403): the user of the API key lacks a privilege"
	case has("timeout", "deadline exceeded", "Timeout"):
		return "no answer from " + hp + ": OPNsense is offline, or a rule drops the connection"
	case has("EOF", "reset by peer"):
		return hp + " closed the connection without answering: another service may use this port"
	}
	return clip(s, 160)
}
