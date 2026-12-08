package main

// OPNsense services: status, start and restart.

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

type Service struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Desc    string `json:"desc"`
	Running bool   `json:"running"`
	Locked  bool   `json:"locked"`
}

func ParseServices(b []byte) ([]Service, error) {
	var r struct {
		Rows []struct {
			ID      string `json:"id"`
			Name    string `json:"name"`
			Desc    string `json:"description"`
			Running int    `json:"running"`
			Locked  int    `json:"locked"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	out := []Service{}
	for _, x := range r.Rows {
		out = append(out, Service{ID: x.ID, Name: x.Name, Desc: x.Desc, Running: x.Running == 1, Locked: x.Locked == 1})
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Desc) < strings.ToLower(out[j].Desc) })
	return out, nil
}

func (a *App) pollServices(ctx context.Context) error {
	var raw json.RawMessage
	if err := a.opn.Get(ctx, "/api/core/service/search", &raw); err != nil {
		return err
	}
	list, err := ParseServices(raw)
	if err != nil {
		return err
	}
	a.mu.Lock()
	old := a.more.Services
	a.more.Services = list
	a.mu.Unlock()
	a.sendMore("services")
	if len(old) > 0 {
		was := map[string]bool{}
		for _, s := range old {
			was[s.Name+"|"+s.ID] = s.Running
		}
		for _, s := range list {
			if a.recentSvcAction(s.Name + "|" + s.ID) {
				continue // started, stopped or restarted from fwdash a moment ago
			}
			if up, ok := was[s.Name+"|"+s.ID]; ok && up && !s.Running {
				a.notif.Fire("service_down", "svc:"+s.Name+"|"+s.ID, "Service stopped: "+s.Desc, s.Desc+" ("+s.Name+") on OPNsense is no longer running", true)
			}
		}
	}
	return nil
}

var svcPart = regexp.MustCompile(`^[A-Za-z0-9._:-]+$`)

func (a *App) handleService(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		Name   string `json:"name"`
		ID     string `json:"id"`
		Action string `json:"action"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil {
		jsonErr(w, 400, "bad request")
		return
	}
	if req.Action != "restart" && req.Action != "start" && req.Action != "stop" {
		jsonErr(w, 400, "action must be start, stop or restart")
		return
	}
	// only services OPNsense lists as not locked
	a.mu.RLock()
	var svc *Service
	for i := range a.more.Services {
		if s := a.more.Services[i]; s.Name == req.Name && s.ID == req.ID {
			svc = &s
		}
	}
	a.mu.RUnlock()
	if svc == nil || svc.Locked {
		jsonErr(w, 400, "unknown or locked service")
		return
	}
	path := "/api/core/service/" + req.Action + "/" + req.Name
	// ids look like "dpinger/WAN_PPPOE"; the part after the name identifies the instance
	if rest := strings.TrimPrefix(req.ID, req.Name); rest != req.ID && strings.HasPrefix(rest, "/") {
		for _, p := range strings.Split(strings.Trim(rest, "/"), "/") {
			if !svcPart.MatchString(p) {
				jsonErr(w, 400, "invalid service id")
				return
			}
		}
		path += rest
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	a.markSvcAction(req.Name + "|" + req.ID)
	var res map[string]any
	if err := a.opn.Post(ctx, path, nil, &res); err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	log.Printf("service %s %s from fwdash", req.Action, req.ID)
	time.Sleep(2 * time.Second)
	a.pollServices(ctx)
	writeJSON(w, map[string]any{"ok": true, "result": res})
}
