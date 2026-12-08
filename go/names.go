package main

// Names: device names (DHCP, or set by hand) and reverse DNS of remote hosts.

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// nameOf must be called with a.mu held.
func (a *App) nameOf(ip string) string {
	if n := a.custom[ip]; n != "" {
		return n
	}
	if n := a.names[ip]; n != "" {
		return n
	}
	return a.rdns[ip]
}

func (a *App) allNames() map[string]string {
	out := map[string]string{}
	for ip := range a.fwIPs {
		out[ip] = "OPNsense (this firewall)"
	}
	for k, v := range a.rdns {
		out[k] = v
	}
	for k, v := range a.names {
		out[k] = v
	}
	for k, v := range a.custom {
		out[k] = v
	}
	return out
}

// resolveNames looks up PTR records for LAN hosts that have no DHCP name.
func (a *App) resolveNames(talkers []Talker) {
	now := time.Now().Unix()
	var todo []string
	a.mu.Lock()
	for _, t := range talkers {
		if a.names[t.IP] == "" && a.custom[t.IP] == "" && now-a.rdnsTried[t.IP] > 3600 {
			a.rdnsTried[t.IP] = now
			todo = append(todo, t.IP)
		}
	}
	a.mu.Unlock()
	for _, ip := range todo {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		names, err := net.DefaultResolver.LookupAddr(ctx, ip)
		cancel()
		if err != nil || len(names) == 0 {
			continue
		}
		n := strings.TrimSuffix(names[0], ".")
		if i := strings.IndexByte(n, 46); i > 0 && (strings.HasSuffix(n, ".home.arpa") || strings.HasSuffix(n, ".lan") || strings.HasSuffix(n, ".local")) {
			n = n[:i]
		}
		a.mu.Lock()
		a.rdns[ip] = n
		a.mu.Unlock()
	}
}

// SetName stores a user-chosen name for an IP ("" removes it).
func (a *App) SetName(ip, name string) error {
	a.mu.Lock()
	if name == "" {
		delete(a.custom, ip)
	} else {
		a.custom[ip] = name
	}
	b, _ := json.Marshal(a.custom)
	a.mu.Unlock()
	if err := a.st.SetSetting("names", string(b)); err != nil {
		return err
	}
	a.mu.RLock()
	names := a.allNames()
	a.mu.RUnlock()
	a.hub.Send("names", names)
	a.hub.Send("devices", a.deviceList())
	return nil
}

func (a *App) loadCustomNames() {
	if v := a.st.Setting("names"); v != "" {
		m := map[string]string{}
		if json.Unmarshal([]byte(v), &m) == nil {
			a.mu.Lock()
			a.custom = m
			a.mu.Unlock()
		}
	}
}

// displayNames: custom/DHCP/rDNS names plus device-list hostnames.
func (a *App) displayNames() map[string]string {
	a.mu.RLock()
	names := a.allNames()
	a.mu.RUnlock()
	for _, d := range a.deviceList() {
		if names[d.IP] == "" && d.Name != "" {
			names[d.IP] = d.Name
		}
	}
	return names
}

func (a *App) handleName(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		IP   string `json:"ip"`
		Name string `json:"name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		jsonErr(w, 400, "bad request")
		return
	}
	ip := net.ParseIP(req.IP)
	if ip == nil {
		jsonErr(w, 400, "invalid IP")
		return
	}
	name := strings.TrimSpace(req.Name)
	if len(name) > 64 {
		jsonErr(w, 400, "name too long")
		return
	}
	if err := a.SetName(ip.String(), name); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// ---------- remote host names (PTR), cached ----------

type hostCache struct {
	mu      sync.Mutex
	names   map[string]string
	tried   map[string]int64
	pending chan string
}

func newHostCache() *hostCache {
	return &hostCache{names: map[string]string{}, tried: map[string]int64{}, pending: make(chan string, 2000)}
}

func (h *hostCache) get(ip string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	n, ok := h.names[ip]
	if !ok && time.Now().Unix()-h.tried[ip] > 6*3600 {
		h.tried[ip] = time.Now().Unix()
		select {
		case h.pending <- ip:
		default:
		}
	}
	return n
}

func (h *hostCache) run(ctx context.Context) {
	for i := 0; i < 6; i++ {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case ip := <-h.pending:
					c, cancel := context.WithTimeout(ctx, 3*time.Second)
					names, err := net.DefaultResolver.LookupAddr(c, ip)
					cancel()
					n := ""
					if err == nil && len(names) > 0 {
						n = strings.TrimSuffix(names[0], ".")
					}
					h.mu.Lock()
					h.names[ip] = n
					if len(h.names) > 50000 {
						h.names = map[string]string{}
						h.tried = map[string]int64{}
					}
					h.mu.Unlock()
				}
			}
		}()
	}
}
