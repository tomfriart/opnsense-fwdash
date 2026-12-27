package main

// The HTTP routes of the API.

import (
	"net/http"
)

func (a *App) Routes(static http.Handler) *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("/", static)
	mux.Handle("/api/live", a.hub)
	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		b, err := a.SnapshotJSON()
		if err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(b)
	})
	mux.HandleFunc("/api/history", a.handleHistory)
	mux.HandleFunc("/api/ip", a.handleIP)
	mux.HandleFunc("/api/block", a.handleBlock)
	mux.HandleFunc("/api/notify", a.handleNotify)
	mux.HandleFunc("/api/name", a.handleName)
	mux.HandleFunc("/api/notify/test", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			jsonErr(w, 405, "POST only")
			return
		}
		if r.URL.Query().Get("kind") == "firmware" {
			writeJSON(w, map[string]string{"sent": a.notif.TestFirmware()})
			return
		}
		if r.URL.Query().Get("kind") == "zenarmor" {
			writeJSON(w, map[string]string{"sent": a.notif.TestZenarmor()})
			return
		}
		if r.URL.Query().Get("kind") == "threat" {
			writeJSON(w, map[string]string{"sent": a.testThreat(r.Context())})
			return
		}
		writeJSON(w, map[string]string{"sent": a.notif.Test()})
	})
	a.extraRoutes(mux)
	a.moreRoutes(mux)
	mux.HandleFunc("/api/notify/list", a.handleNotifyList)
	mux.HandleFunc("/api/notify/delete", a.handleNotifyDelete)
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	return mux
}

func (a *App) extraRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/device", a.handleDevice)
	mux.HandleFunc("/api/mute", a.handleMute)
	mux.HandleFunc("/api/alerts/high", a.handleHighAlerts)
	mux.HandleFunc("/api/threats", a.handleThreats)
	mux.HandleFunc("/api/alerts/hide", a.handleHideAlert)
	mux.HandleFunc("/api/gw", a.handleGW)
	mux.HandleFunc("/api/export", a.handleExport)
	mux.HandleFunc("/api/summary", a.handleSummary)
}

func (a *App) moreRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/conns", a.handleConns)
	mux.HandleFunc("/api/wg/quiet", a.handleWgQuiet)
	mux.HandleFunc("/api/watch", a.handleWatch)
	mux.HandleFunc("/api/schedules", a.handleSchedules)
	mux.HandleFunc("/api/conns/kill", a.handleKillConn)
	mux.HandleFunc("/api/service", a.handleService)
	mux.HandleFunc("/api/config/diff", a.handleConfigDiff)
	mux.HandleFunc("/api/config/snapshots", a.handleSnapshots)
	mux.HandleFunc("/api/config/compare", a.handleCompare)
	mux.HandleFunc("/api/monthly", a.handleMonthly)
	mux.HandleFunc("/api/limit", a.handleLimit)
	mux.HandleFunc("/api/rules/custom", a.handleCustomRules)
	mux.HandleFunc("/api/pause/setup", a.handlePauseSetup)
	mux.HandleFunc("/api/pause", a.handlePause)
	mux.HandleFunc(actPath, a.handleAct)
	mux.HandleFunc("/api/quarantine", a.handleQuarantine)
	mux.HandleFunc("/api/quarantine/approve", a.handleApprove)
	mux.HandleFunc("/api/reputation", a.handleReputation)
	mux.HandleFunc("/api/why", a.handleWhy)
	mux.HandleFunc("/api/replay", a.handleReplay)
	mux.HandleFunc("/api/sinkhole/setup", a.handleSinkSetup)
	mux.HandleFunc("/api/sinkhole", a.handleSinkhole)
	mux.HandleFunc("/api/prefs", a.handlePrefs)
	mux.HandleFunc("/api/crowdsec/unban", a.handleUnban)
	mux.HandleFunc("/api/geoip", a.handleGeoEdit)
	mux.HandleFunc("/api/panels", a.handlePanels)
	mux.HandleFunc("/api/panel", a.handlePanel)
	mux.HandleFunc("/api/report", a.handleReport)
}
