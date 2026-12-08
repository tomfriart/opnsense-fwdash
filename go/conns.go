package main

// Live connections of a device (pf states), and closing one.

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

type Conn struct {
	ID       string `json:"id"`
	Proto    string `json:"proto"`
	Dir      string `json:"dir"`
	Src      string `json:"src"`
	Sport    string `json:"sport"`
	Dst      string `json:"dst"`
	Dport    string `json:"dport"`
	State    string `json:"state"`
	Age      string `json:"age"`
	BytesOut int64  `json:"bytesOut"` // from the initiator
	BytesIn  int64  `json:"bytesIn"`
	Rule     string `json:"rule"`
	NatAddr  string `json:"natAddr,omitempty"` // the address pf translated to (port forwards, redirects)
	CC       string `json:"cc,omitempty"`
	Org      string `json:"org,omitempty"`
	Host     string `json:"host,omitempty"`
}

var stateID = regexp.MustCompile(`^[0-9a-fA-F]{1,16}/[0-9a-fA-F]{1,8}$`)

func ParseStates(b []byte) ([]Conn, error) {
	var r struct {
		Rows []struct {
			ID    string  `json:"id"`
			Proto string  `json:"proto"`
			Dir   string  `json:"direction"`
			Src   string  `json:"src_addr"`
			Sport string  `json:"src_port"`
			Dst   string  `json:"dst_addr"`
			Dport string  `json:"dst_port"`
			State string  `json:"state"`
			Age   string  `json:"age"`
			Bytes []int64 `json:"bytes"`
			Descr string  `json:"descr"`
			Nat   *string `json:"nat_addr"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	out := []Conn{}
	for _, x := range r.Rows {
		c := Conn{ID: x.ID, Proto: strings.ToUpper(x.Proto), Dir: x.Dir, Src: x.Src, Sport: x.Sport, Dst: x.Dst, Dport: x.Dport, State: x.State, Age: x.Age, Rule: x.Descr}
		if x.Nat != nil {
			c.NatAddr = *x.Nat
		}
		if len(x.Bytes) == 2 {
			c.BytesOut, c.BytesIn = x.Bytes[0], x.Bytes[1]
		}
		out = append(out, c)
	}
	return out, nil
}

func (a *App) handleConns(w http.ResponseWriter, r *http.Request) {
	ip := net.ParseIP(r.URL.Query().Get("ip"))
	if ip == nil {
		jsonErr(w, 400, "invalid IP")
		return
	}
	ipS := ip.String()
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	var raw json.RawMessage
	if err := a.opn.Post(ctx, "/api/diagnostics/firewall/query_states", map[string]any{"current": 1, "rowCount": 1000, "searchPhrase": ipS}, &raw); err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	all, err := ParseStates(raw)
	if err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	// pf lists a forwarded/NATed connection twice (in on LAN, out on WAN): keep the LAN side
	out := []Conn{}
	for _, c := range all {
		if c.Src != ipS && c.Dst != ipS {
			continue
		}
		remote := c.Dst
		if c.Dst == ipS {
			remote = c.Src
		}
		if rip := net.ParseIP(remote); rip != nil && !isPrivate(rip) {
			g := a.geo.Lookup(remote)
			c.CC, c.Org = g.CC, g.Org
			if c.Host = a.domains.lookup(ipS, remote); c.Host == "" {
				c.Host = a.hosts.get(remote)
			}
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].BytesIn+out[i].BytesOut > out[j].BytesIn+out[j].BytesOut })
	writeJSON(w, map[string]any{"ip": ipS, "conns": out})
}

func (a *App) handleKillConn(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil || !stateID.MatchString(req.ID) {
		jsonErr(w, 400, "invalid connection id")
		return
	}
	var res struct {
		Result string `json:"result"`
	}
	if err := a.opn.Post(r.Context(), "/api/diagnostics/firewall/del_state/"+req.ID, nil, &res); err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	log.Printf("connection %s closed from fwdash", req.ID)
	writeJSON(w, map[string]any{"ok": true, "result": res.Result})
}
