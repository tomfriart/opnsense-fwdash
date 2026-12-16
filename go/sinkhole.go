package main

// Sinkhole destinations per device: what the user typed, and the addresses
// learned for domains from the device's own DNS answers.

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
)

type SinkDest struct {
	Dest    string   `json:"dest"`              // IPv4 address, IPv4 network or domain
	Learned []string `json:"learned,omitempty"` // for a domain: addresses the device was given
	Added   int64    `json:"added"`
}

var hostLabel = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?$`)

// parseSinkDest normalises what the user typed, or says why it is refused.
func parseSinkDest(s string) (string, error) {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if strings.Contains(s, ":") {
		return "", errors.New("IPv6 is not supported: the sink is IPv4")
	}
	if strings.Contains(s, "/") {
		_, n, err := net.ParseCIDR(s)
		if err != nil || n.IP.To4() == nil {
			return "", fmt.Errorf("%q is not an IPv4 network", s)
		}
		return n.String(), nil
	}
	if ip := net.ParseIP(s); ip != nil {
		return ip.String(), nil
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 || len(s) > 253 {
		return "", fmt.Errorf("%q is not an IPv4 address, network or domain name", s)
	}
	for _, l := range labels {
		if len(l) > 63 || !hostLabel.MatchString(l) {
			return "", fmt.Errorf("%q is not an IPv4 address, network or domain name", s)
		}
	}
	return s, nil
}

func sinkAliasName(ip string) string {
	return "fwdash_sink_" + strings.ReplaceAll(ip, ".", "_")
}

// sinkAliasContent is what the device's alias holds: every destination and learned address once.
func sinkAliasContent(ds []SinkDest) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, d := range ds {
		add(d.Dest)
		for _, l := range d.Learned {
			add(l)
		}
	}
	sort.Strings(out)
	return out
}

func isDomainDest(d string) bool {
	return net.ParseIP(d) == nil && !strings.Contains(d, "/")
}

// sinkMatches says whether a looked-up name is the domain or one of its subdomains.
func sinkMatches(name, dest string) bool {
	if !isDomainDest(dest) {
		return false
	}
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	return name == dest || strings.HasSuffix(name, "."+dest)
}

const sinkMaxLearned = 200 // per domain: an alias stays small enough for OPNsense

// sinkLearn adds the public IPv4 answers a sinkholed device got for its sinkholed
// domains (and their subdomains). It returns the new addresses per device.
func (a *App) sinkLearn(list []agEntry) map[string][]string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.more.Sinkhole) == 0 {
		return nil
	}
	out := map[string][]string{}
	for _, e := range list {
		ds := a.more.Sinkhole[e.Client]
		if len(ds) == 0 {
			continue
		}
		for i := range ds {
			if !sinkMatches(e.Question.Name, ds[i].Dest) {
				continue
			}
			for _, ans := range e.Answer {
				v, _ := ans.Value.(string)
				ip := net.ParseIP(v)
				if ans.Type != "A" || ip == nil || ip.To4() == nil || isPrivate(ip) || len(ds[i].Learned) >= sinkMaxLearned {
					continue
				}
				known := false
				for _, l := range ds[i].Learned {
					known = known || l == ip.String()
				}
				if !known {
					ds[i].Learned = append(ds[i].Learned, ip.String())
					out[e.Client] = append(out[e.Client], ip.String())
				}
			}
		}
	}
	return out
}
