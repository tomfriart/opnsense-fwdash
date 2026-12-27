package main

// OPNsense firmware status and available updates.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"
)

type Firmware struct {
	Status        string  `json:"status"` // "update", "none", ...
	Message       string  `json:"message"`
	NeedsReboot   bool    `json:"needsReboot"`   // a reboot is pending now
	UpdateReboots bool    `json:"updateReboots"` // installing the update will reboot
	Major         string  `json:"major"`         // a major upgrade is available, e.g. "27.1"
	Version       string  `json:"version"`
	Checked       string  `json:"checked"`
	Packages      []FwPkg `json:"packages"`
}

// FwPkg is one package the pending update changes.
type FwPkg struct {
	Name string `json:"name"`
	Kind string `json:"kind"` // upgrade, new, reinstall, remove, downgrade
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
}

func ParseFirmware(b []byte) (Firmware, error) {
	var r struct {
		Status    string `json:"status"`
		Msg       string `json:"status_msg"`
		Reboot    string `json:"needs_reboot"`
		Checked   string `json:"last_check"`
		UpdReboot string `json:"upgrade_needs_reboot"`
		Major     string `json:"upgrade_major_version"`
		Product   struct {
			Version string `json:"product_version"`
		} `json:"product"`
		Upgrade   []rawPkg `json:"upgrade_packages"`
		New       []rawPkg `json:"new_packages"`
		Reinstall []rawPkg `json:"reinstall_packages"`
		Remove    []rawPkg `json:"remove_packages"`
		Downgrade []rawPkg `json:"downgrade_packages"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return Firmware{}, err
	}
	fw := Firmware{Status: r.Status, Message: r.Msg, NeedsReboot: r.Reboot == "1", Version: r.Product.Version, Checked: r.Checked,
		UpdateReboots: r.UpdReboot == "1", Major: r.Major, Packages: []FwPkg{}}
	add := func(kind string, list []rawPkg) {
		for _, p := range list {
			from, to := p.Current, p.New
			if to == "" {
				to = p.Version // new and reinstalled packages carry only "version"
			}
			if kind == "remove" {
				from, to = to, ""
			}
			fw.Packages = append(fw.Packages, FwPkg{Name: p.Name, Kind: kind, From: from, To: to})
		}
	}
	add("upgrade", r.Upgrade)
	add("downgrade", r.Downgrade)
	add("new", r.New)
	add("reinstall", r.Reinstall)
	add("remove", r.Remove)
	return fw, nil
}

type rawPkg struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Current string `json:"current_version"`
	New     string `json:"new_version"`
}

// UpdateText is the notification text: the summary, then one line per package.
func (fw Firmware) UpdateText() string {
	var b strings.Builder
	b.WriteString(fw.Message)
	const maxLines = 25
	for i, p := range fw.Packages {
		if i == maxLines {
			fmt.Fprintf(&b, "\n… and %d more", len(fw.Packages)-maxLines)
			break
		}
		switch p.Kind {
		case "upgrade", "downgrade":
			fmt.Fprintf(&b, "\n• %s %s → %s", p.Name, p.From, p.To)
		case "remove":
			fmt.Fprintf(&b, "\n• %s %s (removed)", p.Name, p.From)
		default:
			fmt.Fprintf(&b, "\n• %s %s (%s)", p.Name, p.To, p.Kind)
		}
	}
	if fw.UpdateReboots {
		b.WriteString("\nThe firewall reboots during this update.")
	}
	if fw.Major != "" {
		b.WriteString("\nA major upgrade to " + fw.Major + " is also available.")
	}
	return b.String()
}

func (a *App) pollFirmware(ctx context.Context) error {
	var raw json.RawMessage
	if err := a.opn.Get(ctx, "/api/core/firmware/status", &raw); err != nil {
		return err
	}
	fw, err := ParseFirmware(raw)
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.firmware = fw
	if fw.Version != "" { // after an update, show the new version right away
		a.health.Version = "OPNsense " + fw.Version
	}
	// which vulnerable packages the pending update replaces follows the update,
	// not the time of the audit
	au := withFixes(a.audit, fw)
	fixesChanged := !sameFixes(au, a.audit)
	a.audit = au
	// the audit was made on another version: audit again now, not in hours
	updated := fw.Version != "" && a.auditVer != "" && fw.Version != a.auditVer
	a.mu.Unlock()
	a.hub.Send("firmware", fw)
	if fixesChanged {
		a.hub.Send("audit", au)
	}
	if updated {
		select {
		case a.fwKick <- struct{}{}:
		default:
		}
	}
	if fw.Status == "update" || fw.Status == "upgrade" {
		// the package list is part of what counts as "new": a different set of packages notifies again
		text := fw.UpdateText()
		if last := a.st.Setting("lastFirmwareMsg"); last != text {
			a.st.SetSetting("lastFirmwareMsg", text)
			title := "OPNsense update available"
			if fw.Version != "" {
				title += " (now " + fw.Version + ")"
			}
			a.notif.Fire("firmware_update", "fw:"+text, title, text, true) // urgent: red in Discord, high priority in ntfy
		}
	}
	return nil
}

// firmwareWait is how often checkFirmware asks whether OPNsense's check is done.
var firmwareWait = 5 * time.Second

// firmwareLoop checks for updates every hour, and right away when OPNsense was
// updated (pollFirmware kicks it), so the security audit follows the update.
func (a *App) firmwareLoop(ctx context.Context) {
	a.loadAudit()
	fails, worked := 0, false
	for {
		wait := time.Hour
		if err := a.checkFirmware(ctx); err == nil {
			worked = true
		} else {
			if ctx.Err() == nil {
				log.Printf("firmware check: %v", err)
			}
			if fails++; !worked {
				wait = retryWait(fails, wait)
			}
		}
		select { // a kick sent during this round was for this round
		case <-a.fwKick:
		default:
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		case <-a.fwKick:
		}
	}
}

// checkFirmware makes OPNsense look for updates (System → Firmware → Check for
// updates), waits for it to finish and reads the result. OPNsense itself only
// checks when someone opens its dashboard. Every auditEvery, and after an
// update of OPNsense, it then also runs the security audit; the two never run
// at the same time.
func (a *App) checkFirmware(ctx context.Context) error {
	if _, ran, err := a.firmwareRun(ctx, "/api/core/firmware/check"); err != nil || !ran {
		return err
	}
	if err := a.pollFirmware(ctx); err != nil {
		return err
	}
	a.mu.RLock()
	due := time.Since(a.auditAt) >= auditEvery || (a.firmware.Version != "" && a.firmware.Version != a.auditVer)
	a.mu.RUnlock()
	if !due {
		return nil
	}
	return a.runAudit(ctx)
}

// firmwareRun starts a firmware action (check, audit) and waits until it is
// done; it returns the action's log. ran is false when it did not start
// because an update or another action is running.
func (a *App) firmwareRun(ctx context.Context, path string) (out string, ran bool, err error) {
	var st struct {
		Status string `json:"status"`
		Log    string `json:"log"`
	}
	get := func() error {
		st.Status, st.Log = "", ""
		return a.opn.Get(ctx, "/api/core/firmware/upgradestatus", &st)
	}
	if err := get(); err != nil || st.Status == "running" {
		return "", false, err
	}
	// until OPNsense starts the action, upgradestatus still shows the previous
	// one; this action is done when its own log is complete
	before := st.Log
	seenRunning := false
	var res struct {
		Status string `json:"status"`
	}
	if err := a.opn.Post(ctx, path, nil, &res); err != nil {
		return "", false, err
	}
	if res.Status != "ok" {
		return "", false, fmt.Errorf("%s: %q", path, res.Status)
	}
	deadline := time.Now().Add(5 * time.Minute)
	for {
		select {
		case <-ctx.Done():
			return "", false, nil
		case <-time.After(firmwareWait):
		}
		if err := get(); err == nil {
			if st.Status == "running" {
				seenRunning = true
			} else if strings.Contains(st.Log, "***DONE***") && (seenRunning || st.Log != before) {
				return st.Log, true, nil
			}
		}
		if time.Now().After(deadline) {
			return "", false, fmt.Errorf("%s still running after 5 minutes", path)
		}
	}
}
