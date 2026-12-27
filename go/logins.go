package main

// Logins to the web GUI and SSH, and which ones are unusual.

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Login struct {
	TS       int64  `json:"ts"`
	User     string `json:"user"`
	Service  string `json:"service"`
	From     string `json:"from"`
	OK       bool   `json:"ok"`
	Fallback bool   `json:"fallback"` // the TOTP step right before a password check of the same attempt
	totp     bool   // checked with TOTP
}

var loginRe = regexp.MustCompile(`user (\S+) (authenticated successfully|failed authentication) for (\S+).* at (\S+)\s*$`)

func ParseLogins(b []byte) ([]Login, error) {
	var r struct {
		Rows []struct {
			TS   string `json:"timestamp"`
			Line string `json:"line"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	out := []Login{}
	for _, x := range r.Rows {
		m := loginRe.FindStringSubmatch(x.Line)
		if m == nil {
			continue
		}
		t, err := time.ParseInLocation("2006-01-02T15:04:05", x.TS, time.Local)
		if err != nil {
			continue
		}
		from := m[4]
		if from == "-" {
			from = "console/SSH"
		}
		out = append(out, Login{TS: t.UnixMilli(), User: m[1], Service: m[3], From: from, OK: m[2] == "authenticated successfully", totp: strings.Contains(x.Line, "TOTP")})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TS > out[j].TS })
	// OPNsense tries TOTP first, so each password check logs a TOTP failure
	// right before it, whether the password is right or wrong: that is one
	// attempt, so the TOTP line is marked and not shown or counted.
	for i := range out {
		if out[i].OK {
			continue
		}
		for j := range out {
			if j != i && (out[j].OK || out[i].totp && !out[j].totp) && out[j].User == out[i].User && out[j].Service == out[i].Service && out[j].From == out[i].From &&
				out[j].TS >= out[i].TS && out[j].TS-out[i].TS <= 10000 {
				out[i].Fallback = true
				break
			}
		}
	}
	return out, nil
}

func (a *App) pollLogins(ctx context.Context) error {
	var raw json.RawMessage
	if err := a.opn.Post(ctx, "/api/diagnostics/log/core/audit", map[string]any{"current": 1, "rowCount": 300, "searchPhrase": "authenticat"}, &raw); err != nil {
		return err
	}
	list, err := ParseLogins(raw)
	if err != nil {
		return err
	}
	if len(list) > 100 {
		list = list[:100]
	}
	last, _ := strconv.ParseInt(a.st.Setting("lastLoginTS"), 10, 64)
	a.mu.Lock()
	a.more.Logins = list
	a.mu.Unlock()
	a.sendMore("logins")
	if len(list) == 0 {
		return nil
	}
	known := a.knownLogins()
	if len(known) == 0 { // learn what is usual from the logins already judged
		for _, l := range list {
			if l.OK && (last == 0 || l.TS <= last) {
				known.add(l)
			}
		}
		a.saveKnownLogins(known)
	}
	if last == 0 { // first run: remember, do not notify about old logins
		a.st.SetSetting("lastLoginTS", strconv.FormatInt(list[0].TS, 10))
		return nil
	}
	// only judge entries older than 15 s, so a TOTP fallback has had time to be followed by its success
	cut := time.Now().Add(-15 * time.Second).UnixMilli()
	newest := last
	for _, l := range list {
		if l.TS <= last || l.TS > cut {
			continue
		}
		newest = max(newest, l.TS)
		key := fmt.Sprintf("login:%d:%s:%s", l.TS, l.User, l.From)
		switch {
		case !l.OK && !l.Fallback:
			a.notif.Fire("login_failed", key, "Failed login to OPNsense", fmt.Sprintf("User %s failed to log in to %s from %s", l.User, l.Service, l.From), false, a.blockButton(ctx, l.From)...)
		case l.OK:
			why := known.unusual(l)
			known.add(l)
			if why == "" && a.notif.Settings().LoginMode != "all" {
				continue // a usual login: only noted on the page
			}
			body := fmt.Sprintf("User %s logged in to %s from %s", l.User, l.Service, l.From)
			if why != "" {
				body += ".\nUnusual: " + why + "."
			}
			a.notif.Fire("login_success", key, "Login to OPNsense", body, why != "")
		}
	}
	a.saveKnownLogins(known)
	if newest > last {
		a.st.SetSetting("lastLoginTS", strconv.FormatInt(newest, 10))
	}
	return nil
}

// loginHabits remembers, per user, the services and addresses that user
// logs in with. A successful login is "unusual" when one of them is new or
// it happens at night (00:00-06:00).
type loginHabits map[string]map[string]bool // user -> "svc:WebGui", "from:1.2.3.4"

func (k loginHabits) add(l Login) {
	if k[l.User] == nil {
		k[l.User] = map[string]bool{}
	}
	k[l.User]["svc:"+l.Service] = true
	k[l.User]["from:"+l.From] = true
}

func (k loginHabits) unusual(l Login) string {
	var why []string
	switch {
	case k[l.User] == nil:
		why = append(why, "first login by this user")
	default:
		if !k[l.User]["svc:"+l.Service] {
			why = append(why, "first login by "+l.User+" to "+l.Service)
		}
		if !k[l.User]["from:"+l.From] {
			why = append(why, "first login by "+l.User+" from "+l.From)
		}
	}
	if h := time.UnixMilli(l.TS).Hour(); h < 6 {
		why = append(why, "at night ("+time.UnixMilli(l.TS).Format("15:04")+")")
	}
	return strings.Join(why, ", ")
}

func (a *App) knownLogins() loginHabits {
	k := loginHabits{}
	json.Unmarshal([]byte(a.st.Setting("loginHabits")), &k)
	return k
}

func (a *App) saveKnownLogins(k loginHabits) {
	if b, err := json.Marshal(k); err == nil {
		a.st.SetSetting("loginHabits", string(b))
	}
}
