package main

// Third batch of features (exposure, logins, certificates, services, network
// health, pausing, schedules and more): their shared state, loaded at start-up
// and sent to the browsers.

import (
	"encoding/json"
)

// More holds the state for this batch, guarded by a.mu.
type More struct {
	Exposure  []Exposed             `json:"exposure"`
	Logins    []Login               `json:"logins"`
	Certs     []Cert                `json:"certs"`
	Services  []Service             `json:"services"`
	IfHealth  []IfHealth            `json:"ifHealth"`
	Pools     []Pool                `json:"pools"`
	Temps     []Temp                `json:"temps"`
	Paused    map[string]int64      `json:"paused"` // ip -> until (ms), 0 = until resumed
	Rules     []CustomRule          `json:"customRules"`
	Limits    map[string]float64    `json:"limits"`    // ip -> GB per month
	WgQuiet   map[string]bool       `json:"wgQuiet"`   // "tunnel/peer" -> no offline alert (phones, laptops)
	Watch     map[string]bool       `json:"watch"`     // mac -> notify when it goes offline / comes back
	Schedules []PauseSchedule       `json:"schedules"` // pause internet at set times
	SchedOn   map[string]int64      `json:"schedOn"`   // ip -> end (ms) of the schedule blocking it now
	SchedSkip map[string]int64      `json:"schedSkip"` // schedule id -> allowed until (ms), "allow until it ends"
	Sinkhole  map[string][]SinkDest `json:"sinkhole"`  // device ip -> destinations sent to the sink
	SinkLog   map[string]bool       `json:"sinkLog"`   // device ip -> its redirected traffic is logged
	Held      map[string]Held       `json:"held"`      // mac -> a new device that waits for approval
	RepOn     bool                  `json:"repOn"`     // an AbuseIPDB key is set
	Prefs     Prefs                 `json:"prefs"`     // page choices shared by every browser
}

func (a *App) loadMore() {
	m := &a.more
	m.Paused, m.Limits = map[string]int64{}, map[string]float64{}
	json.Unmarshal([]byte(a.st.Setting("paused")), &m.Paused)
	json.Unmarshal([]byte(a.st.Setting("customRules")), &m.Rules)
	json.Unmarshal([]byte(a.st.Setting("limits")), &m.Limits)
	json.Unmarshal([]byte(a.st.Setting("wgQuiet")), &m.WgQuiet)
	if m.WgQuiet == nil {
		m.WgQuiet = map[string]bool{}
	}
	json.Unmarshal([]byte(a.st.Setting("watch")), &m.Watch)
	json.Unmarshal([]byte(a.st.Setting("schedules")), &m.Schedules)
	json.Unmarshal([]byte(a.st.Setting("schedSkip")), &m.SchedSkip)
	if m.Watch == nil {
		m.Watch = map[string]bool{}
	}
	if m.SchedSkip == nil {
		m.SchedSkip = map[string]int64{}
	}
	m.SchedOn = map[string]int64{}
	// after a restart, check the alias once: a schedule may have ended while fwdash was down
	a.schedDirty = len(m.Schedules) > 0
	m.Schedules = append([]PauseSchedule{}, m.Schedules...)
	if m.Paused == nil {
		m.Paused = map[string]int64{}
	}
	if m.Limits == nil {
		m.Limits = map[string]float64{}
	}
	m.Sinkhole = map[string][]SinkDest{}
	json.Unmarshal([]byte(a.st.Setting("sinkhole")), &m.Sinkhole)
	if m.Sinkhole == nil { // a stored "null"
		m.Sinkhole = map[string][]SinkDest{}
	}
	m.SinkLog = map[string]bool{}
	json.Unmarshal([]byte(a.st.Setting("sinkLog")), &m.SinkLog)
	if m.SinkLog == nil {
		m.SinkLog = map[string]bool{}
	}
	a.loadChanges()
	a.loadHeld()
	m.RepOn = a.st.Setting(repKey) != ""
	m.Prefs = Prefs{}
	json.Unmarshal([]byte(a.st.Setting("prefs")), &m.Prefs)
	a.compileRules()
}

func (a *App) sendMore(kind string) {
	a.mu.RLock()
	m := a.more
	var v any
	switch kind {
	case "exposure":
		v = m.Exposure
	case "logins":
		v = m.Logins
	case "certs":
		v = m.Certs
	case "services":
		v = m.Services
	case "ifhealth":
		v = map[string]any{"ifs": m.IfHealth, "pools": m.Pools, "temps": m.Temps}
	case "paused":
		v = m.Paused
	case "customRules":
		v = m.Rules
	case "wgQuiet":
		v = m.WgQuiet
	case "watch":
		v = m.Watch
	case "schedules":
		v = map[string]any{"schedules": m.Schedules, "on": m.SchedOn, "skip": m.SchedSkip}
	case "limits":
		v = m.Limits
	case "sinkhole":
		v = m.Sinkhole
	case "sinkLog":
		v = m.SinkLog
	case "held":
		v = m.Held
	case "repOn":
		v = m.RepOn
	case "prefs":
		v = m.Prefs
	}
	a.hub.Send(kind, v) // Send encodes v right away: keep the lock until then
	a.mu.RUnlock()
}
