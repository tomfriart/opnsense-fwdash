package main

// Known vulnerabilities (CVEs) in the packages OPNsense runs: OPNsense's own
// security audit (System → Firmware → Run an audit → Security), which checks
// the installed packages against the FreeBSD vulnerability database.

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

// auditEvery is how often fwdash asks OPNsense for a security audit. The
// vulnerability database changes about daily.
const auditEvery = 6 * time.Hour

// Vuln is one advisory for one installed package.
type Vuln struct {
	Name    string   `json:"name"`    // package name, e.g. "strongswan"
	Version string   `json:"version"` // installed version
	Title   string   `json:"title"`
	CVEs    []string `json:"cves"`
	URL     string   `json:"url"`               // the FreeBSD advisory
	FixedBy string   `json:"fixedBy,omitempty"` // the version the pending OPNsense update installs
}

type Audit struct {
	Checked int64  `json:"checked"` // ms; 0 = no audit yet
	Vulns   []Vuln `json:"vulns"`
}

// ParseAudit reads the log of a finished security audit. ok is false when the
// log is not (all of) an audit.
func ParseAudit(log string) (au Audit, ok bool) {
	if !strings.Contains(log, "***GOT REQUEST TO AUDIT SECURITY***") || !strings.Contains(log, "***DONE***") {
		return au, false
	}
	au.Vulns = []Vuln{}
	name, version := "", ""
	var cur *Vuln
	for _, l := range strings.Split(log, "\n") {
		t := strings.TrimSpace(l)
		switch {
		case strings.HasSuffix(t, " is vulnerable:") && !strings.HasPrefix(l, " "):
			pkg := strings.TrimSuffix(t, " is vulnerable:")
			name, version = pkg, ""
			if i := strings.LastIndex(pkg, "-"); i > 0 {
				name, version = pkg[:i], pkg[i+1:]
			}
			cur = nil
		case name == "" || t == "":
			cur = nil
			if t == "" {
				continue
			}
			if !strings.HasPrefix(l, " ") {
				name = ""
			}
		case strings.HasPrefix(t, "CVE:"):
			if cur != nil {
				cur.CVEs = append(cur.CVEs, strings.TrimSpace(strings.TrimPrefix(t, "CVE:")))
			}
		case strings.HasPrefix(t, "WWW:"):
			if cur != nil {
				cur.URL = strings.TrimSpace(strings.TrimPrefix(t, "WWW:"))
			}
		case strings.HasPrefix(l, " "):
			au.Vulns = append(au.Vulns, Vuln{Name: name, Version: version, Title: t, CVEs: []string{}})
			cur = &au.Vulns[len(au.Vulns)-1]
		default:
			name, cur = "", nil
		}
	}
	return au, true
}

// id names one advisory for one package, to see which ones are new.
func (v Vuln) id() string { return v.Name + " " + v.URL + " " + v.Title }

// auditText is the notification text: one line per package.
func auditText(list []Vuln) string {
	type pkg struct {
		version, fixedBy string
		cves             map[string]bool
		titles           []string
	}
	by := map[string]*pkg{}
	var names []string
	for _, v := range list {
		p := by[v.Name]
		if p == nil {
			p = &pkg{version: v.Version, fixedBy: v.FixedBy, cves: map[string]bool{}}
			by[v.Name] = p
			names = append(names, v.Name)
		}
		p.titles = append(p.titles, v.Title)
		for _, c := range v.CVEs {
			p.cves[c] = true
		}
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		p := by[n]
		cves := make([]string, 0, len(p.cves))
		for c := range p.cves {
			cves = append(cves, c)
		}
		sort.Strings(cves)
		fmt.Fprintf(&b, "• %s %s: %s", n, p.version, p.titles[0])
		if len(p.titles) > 1 {
			fmt.Fprintf(&b, " (+%d more)", len(p.titles)-1)
		}
		if len(cves) > 3 {
			fmt.Fprintf(&b, " (%s … %d CVEs)", cves[0], len(cves))
		} else if len(cves) > 0 {
			fmt.Fprintf(&b, " (%s)", strings.Join(cves, ", "))
		}
		if p.fixedBy != "" {
			fmt.Fprintf(&b, " · the pending OPNsense update installs %s", p.fixedBy)
		} else {
			b.WriteString(" · no newer version available yet")
		}
		b.WriteString("\n")
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// setAudit keeps a finished audit, marks what the pending update fixes and
// notifies about advisories that were not there at the previous audit.
func (a *App) setAudit(au Audit) {
	a.mu.Lock()
	fixes := map[string]string{}
	for _, p := range a.firmware.Packages {
		if p.Kind == "upgrade" {
			fixes[p.Name] = p.To
		}
	}
	for i := range au.Vulns {
		au.Vulns[i].FixedBy = fixes[au.Vulns[i].Name]
	}
	a.audit = au
	a.auditAt = time.UnixMilli(au.Checked)
	a.mu.Unlock()
	a.hub.Send("audit", au)

	seen := map[string]bool{}
	for _, id := range strings.Split(a.st.Setting("auditSeen"), "\n") {
		seen[id] = true
	}
	var ids []string
	var fresh []Vuln
	for _, v := range au.Vulns {
		ids = append(ids, v.id())
		if !seen[v.id()] {
			fresh = append(fresh, v)
		}
	}
	a.st.SetSetting("auditSeen", strings.Join(ids, "\n"))
	if len(fresh) == 0 {
		return
	}
	title := fmt.Sprintf("OPNsense: %d new known vulnerabilit%s", len(fresh), map[bool]string{true: "y", false: "ies"}[len(fresh) == 1])
	text := auditText(fresh)
	a.notif.Fire("vulnerable", "vuln:"+text, title, text, false)
}

// runAudit asks OPNsense for a security audit and keeps the result.
func (a *App) runAudit(ctx context.Context) error {
	log, ran, err := a.firmwareRun(ctx, "/api/core/firmware/audit")
	if err != nil || !ran {
		return err
	}
	au, ok := ParseAudit(log)
	if !ok {
		return fmt.Errorf("security audit: unexpected output")
	}
	au.Checked = time.Now().UnixMilli()
	a.setAudit(au)
	return nil
}
