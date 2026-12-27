package main

// Watches the internet links (the gateways of OPNsense with "WAN" in their name): tells
// when one that has worked goes down or loses packets, and when it is back.

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const (
	wanConfirm = 2                // readings in a row (10 s apart) before a change counts
	wanMaxLoss = 5                // percent; more is a problem
	wanRepeat  = 30 * time.Minute // at most one alert per link in this time
)

// wanLink is what fwdash knows of a link. It is stored, so that an outage during a
// restart is noticed. A link that was never up (a WAN port without a cable) is not here.
type wanLink struct {
	Problem string `json:"problem"` // "", "down" or "loss"
	Since   int64  `json:"since"`   // ms, when Problem began
	Told    string `json:"told"`    // the Problem an alert went out for
	ToldAt  int64  `json:"toldAt"`  // ms

	next string // Problem of the last readings, and how many in a row said so
	run  int
}

// wanGateways leaves the gateways out that are no internet link: OPNsense also lists the
// far end of tunnels and of phones that are often away.
func wanGateways(gws []Gateway) []Gateway {
	var out []Gateway
	for _, g := range gws {
		if strings.Contains(strings.ToUpper(g.Name), "WAN") {
			out = append(out, g)
		}
	}
	return out
}

// checkWAN takes one reading of the links. Only the health poll calls it.
func (a *App) checkWAN(gws []Gateway) {
	if a.wanLinks == nil {
		a.wanLinks = map[string]*wanLink{}
		json.Unmarshal([]byte(a.st.Setting("wanLinks")), &a.wanLinks)
	}
	// several test targets can check one link ("WAN · Google"): its best result counts,
	// because a target that stops answering says nothing about the link
	best := map[string]Gateway{}
	for _, g := range gws {
		g.Name, _, _ = strings.Cut(g.Name, " · ")
		if b, ok := best[g.Name]; !ok || g.Online && (!b.Online || g.Loss < b.Loss) {
			best[g.Name] = g
		}
	}
	now := time.Now()
	changed := false
	for name, g := range best {
		l := a.wanLinks[name]
		if l == nil {
			if !g.Online {
				continue
			}
			l = &wanLink{}
			a.wanLinks[name], changed = l, true
		}
		problem := ""
		if !g.Online {
			problem = "down"
		} else if g.Loss > wanMaxLoss {
			problem = "loss"
		}
		if problem != l.next {
			l.next, l.run = problem, 0
		}
		if l.run++; l.run < wanConfirm {
			continue
		}
		if problem != l.Problem {
			if problem == "" && l.Told != "" {
				a.notif.Fire("wan_down", fmt.Sprintf("wan:back:%s:%d", name, l.Since), name+" is back",
					fmt.Sprintf("%s works again since %s.", name, now.Format("15:04:05")), true)
				l.Told = ""
			}
			l.Problem, l.Since, changed = problem, now.UnixMilli(), true
		}
		// a worse problem is told at once; the same one again only after a while, so that a
		// link that goes up and down does not send a stream of messages
		if problem == "" || l.Told == problem || l.Told == "" && now.UnixMilli()-l.ToldAt < wanRepeat.Milliseconds() {
			continue
		}
		text := fmt.Sprintf("%s has %.0f%% packet loss", name, g.Loss)
		if problem == "down" {
			text = fmt.Sprintf("%s is down since %s", name, time.UnixMilli(l.Since).Format("15:04:05"))
		}
		a.notif.Fire("wan_down", fmt.Sprintf("wan:%s:%s:%d", problem, name, l.Since), "WAN problem", text, true)
		l.Told, l.ToldAt, changed = problem, now.UnixMilli(), true
	}
	if changed {
		b, _ := json.Marshal(a.wanLinks)
		a.st.SetSetting("wanLinks", string(b))
	}
}
