package main

// Custom alert rules: traffic that matches all filled-in conditions sends a
// notification.

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type CustomRule struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	On      string `json:"on"`     // "fw" (firewall log) or "flow" (live device traffic)
	Src     string `json:"src"`    // IP or CIDR, empty = any
	Dst     string `json:"dst"`    // IP or CIDR, empty = any
	Port    int    `json:"port"`   // destination port, fw only
	CC      string `json:"cc"`     // remote country
	Action  string `json:"action"` // fw only: any / block / pass
	Iface   string `json:"iface"`  // fw only
	Urgent  bool   `json:"urgent"`
	src     *net.IPNet
	dst     *net.IPNet
}

func parseNet(s string) (*net.IPNet, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if !strings.Contains(s, "/") {
		ip := net.ParseIP(s)
		if ip == nil {
			return nil, fmt.Errorf("%q is not an IP address or network", s)
		}
		bits := 32
		if ip.To4() == nil {
			bits = 128
		}
		return &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}, nil
	}
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		return nil, fmt.Errorf("%q is not an IP address or network", s)
	}
	return n, nil
}

func (a *App) compileRules() {
	for i := range a.more.Rules {
		r := &a.more.Rules[i]
		r.src, _ = parseNet(r.Src)
		r.dst, _ = parseNet(r.Dst)
	}
}

func inNet(n *net.IPNet, ip string) bool {
	if n == nil {
		return true
	}
	p := net.ParseIP(ip)
	return p != nil && n.Contains(p)
}

func (a *App) matchCustomFw(e FwEvent) {
	a.mu.RLock()
	rules := a.more.Rules
	a.mu.RUnlock()
	for _, r := range rules {
		if !r.Enabled || r.On != "fw" || !inNet(r.src, e.Src) || !inNet(r.dst, e.Dst) ||
			(r.Port > 0 && e.Dport != r.Port) || (r.CC != "" && !strings.EqualFold(r.CC, e.CC)) ||
			(r.Action != "" && r.Action != "any" && r.Action != e.Action) || (r.Iface != "" && !strings.EqualFold(r.Iface, e.Iface)) {
			continue
		}
		port := ""
		if e.Dport > 0 {
			port = ":" + strconv.Itoa(e.Dport)
		}
		a.notif.Fire("custom_rule", "rule:"+r.ID, "Alert rule: "+r.Name,
			fmt.Sprintf("%s %s %s → %s%s on %s (%s)", strings.ToUpper(e.Action), e.Proto, e.Src, e.Dst, port, e.Iface, e.Rule), r.Urgent)
	}
}

func (a *App) matchCustomFlows(talkers []Talker) {
	a.mu.RLock()
	rules := a.more.Rules
	a.mu.RUnlock()
	for _, r := range rules {
		if !r.Enabled || r.On != "flow" {
			continue
		}
		for _, t := range talkers {
			if !inNet(r.src, t.IP) {
				continue
			}
			for _, p := range t.Peers {
				if !inNet(r.dst, p.Addr) || (r.CC != "" && !strings.EqualFold(r.CC, p.CC)) {
					continue
				}
				name := t.Name
				if name == "" {
					name = t.IP
				}
				host := p.Domain
				if host == "" {
					host = p.Host
				}
				a.notif.Fire("custom_rule", "rule:"+r.ID+":"+t.IP, "Alert rule: "+r.Name,
					fmt.Sprintf("%s (%s) is talking to %s %s %s (%s)", name, t.IP, p.Addr, host, p.CC, fmtBps(p.Bps)), r.Urgent)
			}
		}
	}
}

func (a *App) handleCustomRules(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		a.mu.RLock()
		defer a.mu.RUnlock()
		if a.more.Rules == nil {
			writeJSON(w, []CustomRule{})
			return
		}
		writeJSON(w, a.more.Rules)
		return
	}
	if r.Method != "POST" {
		jsonErr(w, 405, "GET or POST")
		return
	}
	var rules []CustomRule
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&rules); err != nil || len(rules) > 100 {
		jsonErr(w, 400, "bad request")
		return
	}
	for i := range rules {
		x := &rules[i]
		x.Name = strings.TrimSpace(x.Name)
		if x.Name == "" || len(x.Name) > 80 {
			return400(w, fmt.Sprintf("rule %d needs a name (max 80 characters)", i+1))
			return
		}
		if x.On != "flow" {
			x.On = "fw"
		}
		var err error
		if x.src, err = parseNet(x.Src); err != nil {
			return400(w, x.Name+": source "+err.Error())
			return
		}
		if x.dst, err = parseNet(x.Dst); err != nil {
			return400(w, x.Name+": destination "+err.Error())
			return
		}
		x.CC = strings.ToUpper(strings.TrimSpace(x.CC))
		if x.CC != "" && !regexp.MustCompile(`^[A-Z]{2}$`).MatchString(x.CC) {
			return400(w, x.Name+": country must be a 2-letter code like CN")
			return
		}
		if x.Port < 0 || x.Port > 65535 {
			return400(w, x.Name+": port must be 0-65535")
			return
		}
		if x.Src == "" && x.Dst == "" && x.Port == 0 && x.CC == "" && x.Iface == "" && (x.Action == "" || x.Action == "any") {
			return400(w, x.Name+": add at least one condition, or it would fire on everything")
			return
		}
		if x.ID == "" {
			x.ID = strconv.FormatInt(time.Now().UnixNano(), 36) + strconv.Itoa(i)
		}
	}
	b, _ := json.Marshal(rules)
	if err := a.st.SetSetting("customRules", string(b)); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	a.mu.Lock()
	a.more.Rules = rules
	a.mu.Unlock()
	a.sendMore("customRules")
	writeJSON(w, map[string]bool{"ok": true})
}
