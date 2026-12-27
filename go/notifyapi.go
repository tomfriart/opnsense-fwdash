package main

// The notifications API: settings, the stored list, and deleting.

import (
	"encoding/json"
	"net/http"
	"strconv"
)

// hiddenSecret is what the browser gets instead of an address or token, and sends back
// when it was not changed.
const hiddenSecret = "••••••"

// secrets are the fields that let anyone who has them post to the channel.
func (c *NotifySettings) secrets() []*string {
	return []*string{&c.TeamsURL, &c.NtfyURL, &c.NtfyToken, &c.TgToken, &c.DiscordURL}
}

func (a *App) handleNotify(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "GET":
		cfg := a.notif.Settings()
		for _, s := range cfg.secrets() {
			if *s != "" {
				*s = hiddenSecret
			}
		}
		writeJSON(w, map[string]any{"settings": cfg, "titles": ruleTitles, "recent": a.st.Notifications(0, 30), "total": a.st.CountNotifications()})
	case "POST":
		var cfg NotifySettings
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&cfg); err != nil {
			jsonErr(w, 400, "bad request")
			return
		}
		old := a.notif.Settings()
		// whoever opens the page can change the address: that must not send the saved token elsewhere
		if cfg.NtfyToken == hiddenSecret && cfg.NtfyURL != hiddenSecret && cfg.NtfyURL != "" && !sameServer(cfg.NtfyURL, old.NtfyURL) {
			jsonErr(w, 400, "the ntfy address is on another server: fill in the token for that server, or clear it")
			return
		}
		for i, s := range cfg.secrets() {
			if *s == hiddenSecret {
				*s = *old.secrets()[i]
			}
		}
		if err := a.notif.Save(cfg); err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	default:
		jsonErr(w, 405, "GET or POST")
	}
}

// ---------- notification list ----------

func (a *App) handleNotifyList(w http.ResponseWriter, r *http.Request) {
	before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 200 {
		limit = 30
	}
	writeJSON(w, map[string]any{"items": a.st.Notifications(before, limit), "total": a.st.CountNotifications()})
}

func (a *App) handleNotifyDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErr(w, 405, "POST only")
		return
	}
	var req struct {
		ID  int64 `json:"id"`
		All bool  `json:"all"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil || (req.ID <= 0 && !req.All) {
		jsonErr(w, 400, "give an id or all")
		return
	}
	id := req.ID
	if req.All {
		id = 0
	}
	if err := a.st.DeleteNotifications(id); err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "total": a.st.CountNotifications()})
}
