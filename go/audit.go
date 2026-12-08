package main

// Known vulnerabilities (CVEs) in the packages OPNsense runs: OPNsense's own
// security audit (System → Firmware → Run an audit → Security), which checks
// the installed packages against the FreeBSD vulnerability database.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// auditEvery is how often fwdash asks OPNsense for a security audit. The
// vulnerability database changes about daily. An update of OPNsense runs one
// sooner (see pollFirmware).
const auditEvery = 6 * time.Hour

// auditMaxPkgs is how many packages one notification lists.
const auditMaxPkgs = 15

const auditStart = "***GOT REQUEST TO AUDIT SECURITY***"

// pkg ends a finished audit with "4 problem(s) in 3 package(s) found." (older
// versions: "0 problem(s) in the installed packages found."). Without it the
// audit did not run to the end, e.g. the database could not be downloaded.
var auditSummary = regexp.MustCompile(`(?m)^(\d+) problem\(s\) in (?:\d+ )?(?:the )?(?:installed )?package(?:\(s\)|s) found`)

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
	Checked  int64  `json:"checked"`  // ms; 0 = no audit yet
	Problems int    `json:"problems"` // as pkg counts them
	Vulns    []Vuln `json:"vulns"`
}

// ParseAudit reads the log of a finished security audit. ok is false when the
// log is not a complete audit.
func ParseAudit(log string) (au Audit, ok bool) {
	if !strings.Contains(log, auditStart) || !strings.Contains(log, "***DONE***") {
		return au, false
	}
	sum := auditSummary.FindStringSubmatch(log)
	if sum == nil {
		return au, false
	}
	au.Problems, _ = strconv.Atoi(sum[1])
	au.Vulns = []Vuln{}
	name, version := "", ""
	var cur *Vuln
	next := false // the next indented line starts an advisory
	for _, l := range strings.Split(log, "\n") {
		t := strings.TrimSpace(l)
		indented := t != "" && (l[0] == ' ' || l[0] == '\t')
		switch {
		case !indented && strings.HasSuffix(t, " is vulnerable:"):
			pkg := strings.TrimSuffix(t, " is vulnerable:")
			name, version = pkg, ""
			if i := strings.LastIndex(pkg, "-"); i > 0 {
				name, version = pkg[:i], pkg[i+1:]
			}
			cur, next = nil, true
		case t == "": // a blank line inside a package: another advisory may follow
			cur, next = nil, name != ""
		case !indented:
			name, cur, next = "", nil, false
		case name == "":
		case strings.HasPrefix(t, "CVE:"):
			if cur != nil {
				cur.CVEs = append(cur.CVEs, strings.TrimSpace(strings.TrimPrefix(t, "CVE:")))
			}
		case strings.HasPrefix(t, "WWW:"):
			if cur != nil {
				cur.URL = strings.TrimSpace(strings.TrimPrefix(t, "WWW:"))
			}
		case next:
			au.Vulns = append(au.Vulns, Vuln{Name: name, Version: version, Title: t, CVEs: []string{}})
			cur, next = &au.Vulns[len(au.Vulns)-1], false
		}
		// any other indented line (dependent packages, notes) is not an advisory
	}
	return au, true
}

// id names one advisory for one package, to see which ones are new.
func (v Vuln) id() string { return v.Name + " " + v.URL + " " + v.Title }

// withFixes marks, on a copy, which vulnerable packages the pending update
// gives a newer version.
func withFixes(au Audit, fw Firmware) Audit {
	fixes := map[string]string{}
	for _, p := range fw.Packages {
		if p.Kind == "upgrade" {
			fixes[p.Name] = p.To
		}
	}
	out := au
	out.Vulns = make([]Vuln, len(au.Vulns))
	for i, v := range au.Vulns {
		v.FixedBy = fixes[v.Name]
		out.Vulns[i] = v
	}
	return out
}

func sameFixes(a, b Audit) bool {
	if len(a.Vulns) != len(b.Vulns) {
		return false
	}
	for i := range a.Vulns {
		if a.Vulns[i].FixedBy != b.Vulns[i].FixedBy {
			return false
		}
	}
	return true
}

// auditText is the notification text: one line per package, at most
// auditMaxPkgs of them.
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
	for i, n := range names {
		if i == auditMaxPkgs {
			fmt.Fprintf(&b, "… and %d more packages (see the OPNsense panel in fwdash)\n", len(names)-auditMaxPkgs)
			break
		}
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

// setAudit keeps a finished audit, made while OPNsense ran version ver, and
// notifies about advisories that were not there at the previous audit.
func (a *App) setAudit(au Audit, ver string) {
	a.mu.Lock()
	au = withFixes(au, a.firmware)
	a.audit, a.auditAt, a.auditVer = au, time.UnixMilli(au.Checked), ver
	a.mu.Unlock()
	a.saveAudit(au, ver)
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

type savedAudit struct {
	Audit   Audit  `json:"audit"`
	Version string `json:"version"`
}

// saveAudit and loadAudit keep the last audit across restarts, so a restart
// neither shows "not checked" nor runs another audit.
func (a *App) saveAudit(au Audit, ver string) {
	b, _ := json.Marshal(savedAudit{Audit: au, Version: ver})
	a.st.SetSetting("audit", string(b))
}

func (a *App) loadAudit() {
	var s savedAudit
	if json.Unmarshal([]byte(a.st.Setting("audit")), &s) != nil || s.Audit.Checked == 0 {
		return
	}
	if s.Audit.Vulns == nil {
		s.Audit.Vulns = []Vuln{}
	}
	a.mu.Lock()
	a.audit, a.auditAt, a.auditVer = s.Audit, time.UnixMilli(s.Audit.Checked), s.Version
	a.mu.Unlock()
}

// runAudit asks OPNsense for a security audit and keeps the result.
func (a *App) runAudit(ctx context.Context) error {
	out, ran, err := a.firmwareRun(ctx, "/api/core/firmware/audit")
	if err != nil || !ran {
		return err
	}
	au, ok := ParseAudit(out)
	if !ok {
		return fmt.Errorf("security audit did not finish (could the firewall download the vulnerability database?)")
	}
	if au.Problems != len(au.Vulns) {
		log.Printf("security audit: pkg counts %d problems, fwdash read %d", au.Problems, len(au.Vulns))
	}
	au.Checked = time.Now().UnixMilli()
	a.mu.RLock()
	ver := a.firmware.Version
	a.mu.RUnlock()
	a.setAudit(au, ver)
	return nil
}
