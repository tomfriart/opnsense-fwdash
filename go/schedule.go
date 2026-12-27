package main

// Watched devices (notify when one goes offline or comes back) and pause
// schedules (no internet at set times, e.g. 21:00-07:00 on school nights).
// Schedules use the same alias and rule as "Pause internet".

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ---------- watched devices ----------

// a device counts as gone once it has been missing from the ARP table this
// long; OPNsense itself drops an idle device from ARP after about 20 minutes
const watchGrace = 3 * time.Minute

type watchState struct {
	gone    map[string]time.Time // mac -> first poll it was missing
	alerted map[string]bool      // mac -> "offline" was sent
}

func (a *App) isWatched(mac string) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.more.Watch[mac]
}

// checkWatch runs after each device poll; arpOK says the ARP table was read
// (when it was not, everybody would look offline).
func (a *App) checkWatch(arpOK bool, now time.Time) {
	if !arpOK {
		return
	}
	type ev struct{ mac, ip, name string }
	var off, back []ev
	a.mu.Lock()
	if a.watch.gone == nil {
		a.watch = watchState{gone: map[string]time.Time{}, alerted: map[string]bool{}}
	}
	for mac := range a.more.Watch {
		ip, name := "", mac
		if d, ok := a.devices[mac]; ok {
			ip = d.IP
			if d.Name != "" {
				name = d.Name
			}
		}
		for _, l := range a.leases {
			if l.MAC == mac {
				ip = l.IP
			}
		}
		if n := a.custom[ip]; n != "" {
			name = n
		}
		if a.present[mac] {
			delete(a.watch.gone, mac)
			if a.watch.alerted[mac] {
				delete(a.watch.alerted, mac)
				back = append(back, ev{mac, ip, name})
			}
			continue
		}
		since, ok := a.watch.gone[mac]
		if !ok {
			a.watch.gone[mac] = now
			continue
		}
		if !a.watch.alerted[mac] && now.Sub(since) >= watchGrace {
			a.watch.alerted[mac] = true
			off = append(off, ev{mac, ip, name})
		}
	}
	a.mu.Unlock()
	stamp := now.Format("15:04")
	for _, e := range off {
		a.notif.Fire("device_watch", "watch:"+e.mac+":"+stamp, e.name+" is offline",
			fmt.Sprintf("%s (%s, %s) is no longer on the network.", e.name, e.ip, e.mac), false)
	}
	for _, e := range back {
		a.notif.Fire("device_watch", "watch:"+e.mac+":"+stamp, e.name+" is back online",
			fmt.Sprintf("%s (%s, %s) is on the network again.", e.name, e.ip, e.mac), false)
	}
}

var macRe = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)

func (a *App) handleWatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		MAC   string `json:"mac"`
		Watch bool   `json:"watch"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil {
		jsonErr(w, 400, "bad request")
		return
	}
	mac := strings.ToLower(req.MAC)
	if !macRe.MatchString(mac) {
		jsonErr(w, 400, "give a MAC address")
		return
	}
	a.mu.Lock()
	if req.Watch {
		a.more.Watch[mac] = true
	} else {
		delete(a.more.Watch, mac)
		if a.watch.gone != nil {
			delete(a.watch.gone, mac)
			delete(a.watch.alerted, mac)
		}
	}
	a.mu.Unlock()
	if err := a.saveWatch(); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *App) saveWatch() error {
	a.mu.RLock()
	b, _ := json.Marshal(a.more.Watch)
	a.mu.RUnlock()
	if err := a.st.SetSetting("watch", string(b)); err != nil {
		return err
	}
	a.sendMore("watch")
	return nil
}

// ---------- pause schedules ----------

type PauseSchedule struct {
	ID      string `json:"id"`
	MAC     string `json:"mac"`
	IP      string `json:"ip"`   // last known address; the current DHCP lease wins
	Days    []int  `json:"days"` // days the pause starts: 0 = Sunday ... 6 = Saturday
	From    string `json:"from"` // "21:00"
	To      string `json:"to"`   // "07:00"; earlier than From = the next morning
	Enabled bool   `json:"enabled"`
}

func hhmm(s string) (int, bool) {
	p := strings.Split(s, ":")
	if len(p) != 2 || len(p[0]) != 2 || len(p[1]) != 2 {
		return 0, false
	}
	h, e1 := strconv.Atoi(p[0])
	m, e2 := strconv.Atoi(p[1])
	if e1 != nil || e2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}

// activeAt says whether the schedule blocks at t, and until when.
func (s PauseSchedule) activeAt(t time.Time) (bool, time.Time) {
	from, ok1 := hhmm(s.From)
	to, ok2 := hhmm(s.To)
	if !s.Enabled || !ok1 || !ok2 || from == to {
		return false, time.Time{}
	}
	for back := 0; back <= 1; back++ { // a window can start yesterday evening
		day := time.Date(t.Year(), t.Month(), t.Day()-back, 0, 0, 0, 0, t.Location())
		on := false
		for _, d := range s.Days {
			if d == int(day.Weekday()) {
				on = true
			}
		}
		if !on {
			continue
		}
		// time.Date, not adding minutes to midnight: right on daylight-saving days too
		endDay := day.Day()
		if to < from {
			endDay++ // ends the next morning
		}
		start := time.Date(day.Year(), day.Month(), day.Day(), from/60, from%60, 0, 0, t.Location())
		end := time.Date(day.Year(), day.Month(), endDay, to/60, to%60, 0, 0, t.Location())
		if !t.Before(start) && t.Before(end) {
			return true, end
		}
	}
	return false, time.Time{}
}

// scheduledNow lists the addresses that schedules block right now (ip -> end, ms).
func (a *App) scheduledNow(t time.Time) map[string]int64 {
	a.mu.RLock()
	defer a.mu.RUnlock()
	lease := map[string]string{}
	for _, l := range a.leases {
		lease[l.MAC] = l.IP
	}
	out := map[string]int64{}
	for _, s := range a.more.Schedules {
		on, end := s.activeAt(t)
		if !on || a.more.SchedSkip[s.ID] >= end.UnixMilli() {
			continue // not now, or allowed for the rest of this window
		}
		ip := s.IP
		if l := lease[s.MAC]; l != "" {
			ip = l
		}
		if ip != "" && end.UnixMilli() > out[ip] {
			out[ip] = end.UnixMilli()
		}
	}
	return out
}

// applySchedules runs every 30 s and changes the pause alias when a
// schedule starts or ends.
func (a *App) applySchedules(ctx context.Context) error {
	now := time.Now()
	want := a.scheduledNow(now)
	a.mu.Lock()
	for id, until := range a.more.SchedSkip { // forget skips of windows that ended
		if until < now.UnixMilli() {
			delete(a.more.SchedSkip, id)
		}
	}
	same := len(want) == len(a.more.SchedOn) && !a.schedDirty
	var started []string
	for ip, end := range want {
		if old, ok := a.more.SchedOn[ip]; !ok || old != end {
			same = false
		}
		if _, ok := a.more.SchedOn[ip]; !ok {
			started = append(started, ip)
		}
	}
	a.mu.Unlock()
	if same {
		return nil
	}
	aliasMu.Lock()
	defer aliasMu.Unlock()
	a.mu.Lock()
	old := a.more.SchedOn
	a.more.SchedOn = want
	a.mu.Unlock()
	if err := a.syncPauseAlias(ctx); err != nil {
		a.mu.Lock()
		a.more.SchedOn = old
		a.schedDirty = true // retry in 30 s
		a.mu.Unlock()
		return err
	}
	a.mu.Lock()
	a.schedDirty = false
	a.mu.Unlock()
	for _, ip := range started { // drop open connections so the pause takes effect now
		afterApply(ctx, func(ctx context.Context) {
			a.opn.Post(ctx, "/api/diagnostics/firewall/kill_states", map[string]string{"filter": ip}, nil)
		})
		log.Printf("schedule: paused %s", ip)
	}
	a.sendMore("schedules")
	return nil
}

func (a *App) saveSchedules() error {
	a.mu.RLock()
	b, _ := json.Marshal(a.more.Schedules)
	k, _ := json.Marshal(a.more.SchedSkip)
	a.mu.RUnlock()
	if err := a.st.SetSetting("schedules", string(b)); err != nil {
		return err
	}
	return a.st.SetSetting("schedSkip", string(k))
}

// POST /api/schedules  {schedule}            add or change
// POST /api/schedules  {"id":..,"delete":true}
// POST /api/schedules  {"id":..,"skip":true}  allow internet until this window ends
// POST /api/schedules  {"id":..,"skip":false} undo that
func (a *App) handleSchedules(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		a.mu.RLock()
		defer a.mu.RUnlock()
		writeJSON(w, map[string]any{"schedules": a.more.Schedules, "on": a.more.SchedOn, "skip": a.more.SchedSkip})
		return
	}
	var req struct {
		PauseSchedule
		Delete bool  `json:"delete"`
		Skip   *bool `json:"skip"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		jsonErr(w, 400, "bad request")
		return
	}
	s := req.PauseSchedule
	now := time.Now()
	a.mu.Lock()
	idx := -1
	for i, x := range a.more.Schedules {
		if x.ID == s.ID && s.ID != "" {
			idx = i
		}
	}
	switch {
	case req.Delete || req.Skip != nil:
		if idx < 0 {
			a.mu.Unlock()
			jsonErr(w, 404, "unknown schedule")
			return
		}
		if req.Delete {
			a.more.Schedules = append(a.more.Schedules[:idx], a.more.Schedules[idx+1:]...)
			delete(a.more.SchedSkip, s.ID)
		} else if *req.Skip {
			on, end := a.more.Schedules[idx].activeAt(now)
			if !on {
				a.mu.Unlock()
				jsonErr(w, 400, "this schedule is not active now")
				return
			}
			a.more.SchedSkip[s.ID] = end.UnixMilli()
		} else {
			delete(a.more.SchedSkip, s.ID)
		}
	default:
		s.MAC = strings.ToLower(s.MAC)
		ip := net.ParseIP(s.IP)
		_, f := hhmm(s.From)
		_, t := hhmm(s.To)
		days := map[int]bool{}
		for _, d := range s.Days {
			if d >= 0 && d <= 6 {
				days[d] = true
			}
		}
		_, self := a.fwIPs[s.IP]
		if !macRe.MatchString(s.MAC) || ip == nil || !isPrivate(ip) || self || !f || !t || s.From == s.To || len(days) == 0 || len(days) != len(s.Days) {
			a.mu.Unlock()
			jsonErr(w, 400, "give a device, at least one day and two different times (HH:MM)")
			return
		}
		if idx < 0 {
			if len(a.more.Schedules) >= 100 {
				a.mu.Unlock()
				jsonErr(w, 400, "too many schedules")
				return
			}
			s.ID = strconv.FormatInt(now.UnixNano(), 36)
			a.more.Schedules = append(a.more.Schedules, s)
		} else {
			a.more.Schedules[idx] = s
			delete(a.more.SchedSkip, s.ID)
		}
	}
	a.mu.Unlock()
	if err := a.saveSchedules(); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := a.applySchedules(ctx); err != nil {
		a.sendMore("schedules")
		jsonErr(w, 502, "saved, but OPNsense could not be updated yet (fwdash retries every 30 s): "+err.Error())
		return
	}
	a.sendMore("schedules")
	writeJSON(w, map[string]any{"ok": true, "id": s.ID})
}
