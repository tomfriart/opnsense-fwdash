package main

// Maps remote IPs to the domain a LAN device looked up, using Unbound's
// query log on OPNsense. The log only holds the question, so each new
// domain is resolved once here to learn its addresses.

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"time"
)

type DNSQuery struct {
	Time   int64  `json:"time"`
	Client string `json:"client"`
	Type   string `json:"type"`
	Domain string `json:"domain"`
	Action string `json:"action"`
}

func ParseQueries(b []byte) ([]DNSQuery, error) {
	var r struct {
		Rows []DNSQuery `json:"rows"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	out := r.Rows[:0]
	for _, q := range r.Rows {
		q.Domain = strings.TrimSuffix(strings.ToLower(q.Domain), ".")
		if q.Domain == "" || q.Client == "" || q.Client == "localhost" ||
			(q.Type != "A" && q.Type != "AAAA") || !strings.EqualFold(q.Action, "pass") ||
			strings.HasSuffix(q.Domain, ".arpa") || !strings.Contains(q.Domain, ".") {
			continue
		}
		out = append(out, q)
	}
	return out, nil
}

type domainMap struct {
	mu       sync.Mutex
	byIP     map[string]string // remote ip -> domain
	byClient map[string]string // client|remote -> domain
	resolved map[string]int64  // domain -> unix time last resolved
	clients  map[string]bool   // LAN clients seen using Unbound
	queue    chan [2]string    // client, domain
}

func newDomainMap() *domainMap {
	return &domainMap{byIP: map[string]string{}, byClient: map[string]string{}, resolved: map[string]int64{},
		clients: map[string]bool{}, queue: make(chan [2]string, 4000)}
}

func (d *domainMap) lookup(client, remote string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if n := d.byClient[client+"|"+remote]; n != "" {
		return n
	}
	return d.byIP[remote]
}

func (d *domainMap) usingUnbound() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]string, 0, len(d.clients))
	for c := range d.clients {
		out = append(out, c)
	}
	return out
}

func (d *domainMap) run(ctx context.Context) {
	for i := 0; i < 4; i++ {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case job := <-d.queue:
					c, cancel := context.WithTimeout(ctx, 3*time.Second)
					ips, err := net.DefaultResolver.LookupHost(c, job[1])
					cancel()
					if err != nil {
						continue
					}
					d.mu.Lock()
					if len(d.byIP) > 100000 {
						d.byIP, d.byClient = map[string]string{}, map[string]string{}
					}
					for _, ip := range ips {
						d.byIP[ip] = job[1]
						d.byClient[job[0]+"|"+ip] = job[1]
					}
					d.mu.Unlock()
				}
			}
		}()
	}
}

// pollDNS reads Unbound's recent queries; client names (host.home.arpa)
// are mapped back to IPs through the device list.
func (a *App) pollDNS(ctx context.Context) error {
	if len(a.ags) > 0 {
		return nil // AdGuard Home answers DNS: its log is read instead (adguard.go)
	}
	var raw json.RawMessage
	if err := a.opn.Post(ctx, "/api/unbound/overview/search_queries", map[string]any{"current": 1, "rowCount": 2000}, &raw); err != nil {
		return err
	}
	qs, err := ParseQueries(raw)
	if err != nil {
		return err
	}
	a.mu.RLock()
	byHost := map[string]string{}
	for ip, n := range a.allNames() {
		byHost[strings.ToLower(n)] = ip
	}
	a.mu.RUnlock()
	d := a.domains
	now := time.Now().Unix()
	for _, q := range qs {
		client := q.Client
		if net.ParseIP(client) == nil {
			h := strings.ToLower(client)
			if i := strings.IndexByte(h, '.'); i > 0 {
				h = h[:i]
			}
			if ip, ok := byHost[h]; ok {
				client = ip
			} else {
				continue
			}
		}
		d.mu.Lock()
		d.clients[client] = true
		last := d.resolved[q.Domain]
		fresh := now-last > 600
		if fresh {
			d.resolved[q.Domain] = now
			if len(d.resolved) > 50000 {
				d.resolved = map[string]int64{}
			}
		}
		d.mu.Unlock()
		if fresh {
			select {
			case d.queue <- [2]string{client, q.Domain}:
			default:
			}
		}
	}
	return nil
}
