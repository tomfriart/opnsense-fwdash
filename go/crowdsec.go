package main

// CrowdSec: bans and alerts, and unbanning an IP.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

type CSBan struct {
	ID      int64  `json:"id"`
	IP      string `json:"ip"`
	Reason  string `json:"reason"`
	CC      string `json:"cc"`
	AS      string `json:"as"`
	Events  int    `json:"events"`
	Expires string `json:"expires"`
	Action  string `json:"action"`
}

type CSAlert struct {
	IP        string `json:"ip"`
	Reason    string `json:"reason"`
	CC        string `json:"cc"`
	AS        string `json:"as"`
	Created   int64  `json:"created"`
	Decisions string `json:"decisions"`
}

type CrowdSec struct {
	Running    bool      `json:"running"`
	Bans       []CSBan   `json:"bans"`
	Alerts     []CSAlert `json:"alerts"`
	Community  int64     `json:"community"`  // IPv4 blocklist size
	Community6 int64     `json:"community6"` // IPv6 blocklist size
	Updated    int64     `json:"updated"`
}

func stripScope(v string) string {
	if i := strings.IndexByte(v, ':'); i >= 0 && strings.EqualFold(v[:i], "ip") {
		return v[i+1:]
	}
	return v
}

func ParseCrowdSec(dec, alerts []byte) ([]CSBan, []CSAlert, error) {
	var d struct {
		Rows []struct {
			ID      int64  `json:"id"`
			Scope   string `json:"scope_value"`
			Reason  string `json:"reason"`
			Action  string `json:"action"`
			CC      string `json:"country"`
			AS      string `json:"as"`
			Events  int    `json:"events_count"`
			Expires string `json:"expiration"`
		} `json:"rows"`
	}
	var a struct {
		Rows []struct {
			Value     string `json:"value"`
			Reason    string `json:"reason"`
			CC        string `json:"country"`
			AS        string `json:"as"`
			Decisions string `json:"decisions"`
			Created   string `json:"created"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(dec, &d); err != nil {
		return nil, nil, err
	}
	if err := json.Unmarshal(alerts, &a); err != nil {
		return nil, nil, err
	}
	bans := []CSBan{}
	for _, x := range d.Rows {
		bans = append(bans, CSBan{ID: x.ID, IP: stripScope(x.Scope), Reason: x.Reason, CC: x.CC, AS: x.AS, Events: x.Events, Expires: x.Expires, Action: x.Action})
	}
	al := []CSAlert{}
	for _, x := range a.Rows {
		t, _ := time.Parse(time.RFC3339, x.Created)
		al = append(al, CSAlert{IP: stripScope(x.Value), Reason: x.Reason, CC: x.CC, AS: x.AS, Decisions: x.Decisions, Created: t.UnixMilli()})
	}
	sort.Slice(al, func(i, j int) bool { return al[i].Created > al[j].Created })
	return bans, al, nil
}

func (a *App) pollCrowdSec(ctx context.Context) error {
	var st struct {
		Status string `json:"status"`
	}
	if err := a.opn.Get(ctx, "/api/crowdsec/service/status", &st); err != nil {
		return err // plugin not installed: stay quiet after logging once a minute
	}
	var dec, al json.RawMessage
	if err := a.opn.Get(ctx, "/api/crowdsec/decisions/search", &dec); err != nil {
		return err
	}
	if err := a.opn.Get(ctx, "/api/crowdsec/alerts/search", &al); err != nil {
		return err
	}
	bans, alerts, err := ParseCrowdSec(dec, al)
	if err != nil {
		return err
	}
	if len(alerts) > 100 {
		alerts = alerts[:100]
	}
	count := func(alias string) int64 {
		var r struct {
			Total int64 `json:"total"`
		}
		a.opn.Post(ctx, "/api/firewall/alias_util/list/"+alias, map[string]any{"current": 1, "rowCount": 1}, &r)
		return r.Total
	}
	cs := CrowdSec{Running: st.Status == "running", Bans: bans, Alerts: alerts,
		Community: count("crowdsec_blocklists"), Community6: count("crowdsec6_blocklists"), Updated: time.Now().UnixMilli()}
	a.mu.Lock()
	old := a.crowdsec
	a.crowdsec = cs
	a.mu.Unlock()
	a.hub.Send("crowdsec", cs)
	if old.Updated > 0 {
		seen := map[string]bool{}
		for _, b := range old.Bans {
			seen[b.IP] = true
		}
		for _, b := range bans {
			if !seen[b.IP] {
				a.notif.Fire("crowdsec_ban", "cs:"+b.IP, "CrowdSec banned "+b.IP,
					fmt.Sprintf("%s (%s) · %s · %d events · expires in %s", b.IP, joinSet(b.CC, b.AS), b.Reason, b.Events, b.Expires), false)
			}
		}
	}
	return nil
}

// ---------- unban ----------

func (a *App) handleUnban(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		ID int64 `json:"id"`
	}
	// the plugin passes the id to a shell command unchecked: only ever send a known numeric id
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil || req.ID <= 0 {
		jsonErr(w, 400, "invalid decision id")
		return
	}
	a.mu.RLock()
	known := false
	for _, b := range a.crowdsec.Bans {
		known = known || b.ID == req.ID
	}
	a.mu.RUnlock()
	if !known {
		jsonErr(w, 400, "no active ban with that id")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	var res struct {
		Result string `json:"result"`
	}
	if err := a.opn.Post(ctx, "/api/crowdsec/decisions/del/"+strconv.FormatInt(req.ID, 10), nil, &res); err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	log.Printf("crowdsec: decision %d deleted from fwdash (%s)", req.ID, res.Result)
	a.pollCrowdSec(ctx)
	writeJSON(w, map[string]any{"ok": res.Result == "deleted", "result": res.Result})
}

// joinSet joins the parts that are not empty: "LT", or "US, DIGITALOCEAN-ASN".
func joinSet(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return "unknown"
	}
	return strings.Join(out, ", ")
}
