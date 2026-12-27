package main

// fwdash checks itself for known vulnerabilities: the Go version it was built
// with, the Go modules in it and the Debian packages of its image, against
// OSV.dev (https://osv.dev), once a day. Only the names and versions of these
// public packages are sent.
//
// OSV matches versions. A Go advisory also names the packages with the flaw
// (net/http, golang.org/x/sys/windows, …); fwdash reads which packages it
// contains from the function table of its own program file, so an advisory
// about a package fwdash does not contain, or about another operating system,
// is left out. Single functions are not compared: the compiler inlines small
// ones, and they are then missing from that table.

import (
	"bytes"
	"context"
	"debug/elf"
	"debug/gosym"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	osvAPI         = "https://api.osv.dev/v1"
	selfCheckEvery = 24 * time.Hour
	selfRetry      = time.Hour
	selfMaxShown   = 10 // advisories listed in a notification
)

// SelfVuln is a known vulnerability in a package of fwdash itself.
type SelfVuln struct {
	ID      string   `json:"id"`      // GO-2026-1234, DLA-4845-1, …
	Pkg     string   `json:"pkg"`     // stdlib, a Go module or a Debian package
	Version string   `json:"version"` // the version in fwdash
	Title   string   `json:"title"`
	CVEs    []string `json:"cves"`
	URL     string   `json:"url"`
	Fixed   string   `json:"fixed,omitempty"` // the first version with the fix
}

// SelfAudit is the last check of fwdash itself.
type SelfAudit struct {
	Off     bool       `json:"off,omitempty"` // switched off with SELF_VULN_CHECK=false
	Checked int64      `json:"checked"`       // ms; 0 = not yet
	Go      string     `json:"go"`            // the Go version fwdash was built with
	Modules int        `json:"modules"`       // Go modules in fwdash
	Debian  int        `json:"debian"`        // Debian packages in the image
	Precise bool       `json:"precise"`       // advisories were matched to the packages fwdash contains
	Skipped int        `json:"skipped"`       // advisories for code fwdash does not contain, another system or withdrawn
	Vulns   []SelfVuln `json:"vulns"`
	Err     string     `json:"err,omitempty"` // the last check failed (the result above is older)
	Build   string     `json:"build,omitempty"`
}

type selfPkg struct{ Eco, Name, Version string }

// goVer turns runtime.Version() ("go1.25.3", "go1.25.3 X:nocoverageredesign")
// into an OSV version; "" for a development build.
func goVer(v string) string {
	f := strings.Fields(v)
	if len(f) == 0 {
		return ""
	}
	v = strings.TrimPrefix(f[0], "go")
	if v == "" || strings.HasPrefix(v, "devel") {
		return ""
	}
	return v
}

// selfPackages lists what fwdash is made of: the Go standard library, its Go
// modules and the Debian packages of the image (dpkgDir, in a distroless image
// one file per package).
func selfPackages(bi *debug.BuildInfo, goVersion, dpkgDir, debEco string) (pkgs []selfPkg, modules, deb int) {
	if v := goVer(goVersion); v != "" {
		pkgs = append(pkgs, selfPkg{"Go", "stdlib", v})
	}
	if bi != nil {
		for _, d := range bi.Deps {
			if d.Replace != nil {
				d = d.Replace
			}
			if d.Path == "" || d.Version == "" || d.Version == "(devel)" {
				continue
			}
			pkgs = append(pkgs, selfPkg{"Go", d.Path, strings.TrimPrefix(d.Version, "v")})
			modules++
		}
	}
	if debEco != "" {
		for _, p := range readDpkg(dpkgDir) {
			pkgs = append(pkgs, selfPkg{debEco, p[0], p[1]})
			deb++
		}
	}
	return pkgs, modules, deb
}

// readDpkg reads package names and versions from a status.d folder.
func readDpkg(dir string) [][2]string {
	files, _ := os.ReadDir(dir)
	var out [][2]string
	for _, f := range files {
		if f.IsDir() || strings.Contains(f.Name(), ".") {
			continue // *.md5sums
		}
		b, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil {
			continue
		}
		var name, ver string
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "Package: "); ok && name == "" {
				name = strings.TrimSpace(v)
			}
			if v, ok := strings.CutPrefix(l, "Version: "); ok && ver == "" {
				ver = strings.TrimSpace(v)
			}
		}
		if name != "" && ver != "" {
			out = append(out, [2]string{name, ver})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0] < out[j][0] })
	return out
}

// debianEco is the OSV ecosystem of a Debian image ("Debian:12"), from its
// os-release file; "" when it is not Debian.
func debianEco(files ...string) string {
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var id, ver string
		for _, l := range strings.Split(string(b), "\n") {
			k, v, _ := strings.Cut(l, "=")
			v = strings.Trim(strings.TrimSpace(v), `"`)
			switch k {
			case "ID":
				id = v
			case "VERSION_ID":
				ver = v
			}
		}
		if id == "debian" && ver != "" {
			return "Debian:" + ver
		}
		return ""
	}
	return ""
}

// funcSet is the packages a Go program contains functions of.
type funcSet struct{ pkgs map[string]bool }

// normFunc splits a function name of the program ("net/http.(*Client).Do",
// "pkg.F[...]") into its package and the rest, in the form of OSV's symbols
// ("net/http", "Client.Do").
func normFunc(name string) (pkg, sym string) {
	name = strings.ReplaceAll(name, "[...]", "")
	slash := strings.LastIndex(name, "/")
	dot := strings.Index(name[slash+1:], ".")
	if dot < 0 {
		return "", ""
	}
	pkg, sym = name[:slash+1+dot], name[slash+1+dot+1:]
	sym = strings.NewReplacer("(*", "", ")", "").Replace(sym)
	return pkg, sym
}

// readFuncs reads the function names from a Go program file (also a stripped
// one: they are in its .gopclntab section).
func readFuncs(path string) (*funcSet, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	pcln, text := f.Section(".gopclntab"), f.Section(".text")
	if pcln == nil || text == nil {
		return nil, errors.New("no Go function table")
	}
	data, err := pcln.Data()
	if err != nil {
		return nil, err
	}
	tab, err := gosym.NewTable(nil, gosym.NewLineTable(data, text.Addr))
	if err != nil {
		return nil, err
	}
	fs := &funcSet{pkgs: map[string]bool{}}
	for _, fn := range tab.Funcs {
		if pkg, _ := normFunc(fn.Name); pkg != "" {
			fs.pkgs[pkg] = true
		}
	}
	return fs, nil
}

// osvVuln is the part of an OSV advisory fwdash reads.
type osvVuln struct {
	ID        string   `json:"id"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Aliases   []string `json:"aliases"`
	Withdrawn string   `json:"withdrawn"`
	Affected  []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
		EcosystemSpecific json.RawMessage `json:"ecosystem_specific"`
	} `json:"affected"`
	DatabaseSpecific json.RawMessage `json:"database_specific"`
}

type osvImport struct {
	Path   string   `json:"path"`
	GOOS   []string `json:"goos"`
	GOARCH []string `json:"goarch"`
}

func has(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// applies says whether advisory v concerns package p of fwdash: for Go, on
// this system and in a package fwdash contains (fs nil: not known, so yes);
// for Debian, a security update (not e.g. new time zone data).
func applies(v *osvVuln, p selfPkg, fs *funcSet) bool {
	if v.Withdrawn != "" {
		return false
	}
	if p.Eco != "Go" {
		if strings.HasPrefix(v.ID, "DSA-") || strings.HasPrefix(v.ID, "DLA-") {
			return strings.Contains(strings.ToLower(v.Summary+" "+v.Details), "security")
		}
		return fixedIn(v, p) != "" // a CVE entry: only once there is a fix
	}
	for _, af := range v.Affected {
		if af.Package.Name != p.Name {
			continue
		}
		var es struct {
			Imports []osvImport `json:"imports"`
		}
		json.Unmarshal(af.EcosystemSpecific, &es)
		if len(es.Imports) == 0 {
			return true // the whole module
		}
		for _, im := range es.Imports {
			if (len(im.GOOS) > 0 && !has(im.GOOS, runtime.GOOS)) || (len(im.GOARCH) > 0 && !has(im.GOARCH, runtime.GOARCH)) {
				continue
			}
			if fs == nil || fs.pkgs[im.Path] {
				return true
			}
		}
	}
	return false
}

// semverLess compares "1.22.2" and "0.44.0" (pre-releases count as the release).
func semverLess(a, b string) bool {
	num := func(s string) []int {
		s, _, _ = strings.Cut(s, "-")
		var out []int
		for _, p := range strings.Split(s, ".") {
			n, _ := strconv.Atoi(p)
			out = append(out, n)
		}
		return out
	}
	x, y := num(a), num(b)
	for i := 0; i < len(x) || i < len(y); i++ {
		var u, w int
		if i < len(x) {
			u = x[i]
		}
		if i < len(y) {
			w = y[i]
		}
		if u != w {
			return u < w
		}
	}
	return false
}

// fixedIn is the first version that fixes v for p ("" = no fix yet).
func fixedIn(v *osvVuln, p selfPkg) string {
	best := ""
	for _, af := range v.Affected {
		if af.Package.Name != p.Name {
			continue
		}
		for _, r := range af.Ranges {
			for _, e := range r.Events {
				f := e["fixed"]
				if f == "" {
					continue
				}
				if p.Eco != "Go" {
					best = f // Debian: one fix per release
					continue
				}
				if semverLess(p.Version, f) && (best == "" || semverLess(f, best)) {
					best = f
				}
			}
		}
	}
	return best
}

func (v *osvVuln) toSelf(p selfPkg) SelfVuln {
	title := strings.TrimSpace(v.Summary)
	if title == "" {
		title, _, _ = strings.Cut(strings.TrimSpace(v.Details), "\n")
	}
	if len(title) > 200 {
		title = title[:200] + "…"
	}
	if title == "" {
		title = v.ID
	}
	var cves []string
	for _, a := range v.Aliases {
		if strings.HasPrefix(a, "CVE-") {
			cves = append(cves, a)
		}
	}
	sort.Strings(cves)
	var db struct {
		URL string `json:"url"`
	}
	json.Unmarshal(v.DatabaseSpecific, &db)
	url := db.URL
	if !strings.HasPrefix(url, "https://") {
		url = "https://osv.dev/vulnerability/" + v.ID
	}
	return SelfVuln{ID: v.ID, Pkg: p.Name, Version: p.Version, Title: title, CVEs: cves, URL: url, Fixed: fixedIn(v, p)}
}

func osvDo(ctx context.Context, hc *http.Client, method, url string, body []byte, into any) error {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "fwdash")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("OSV.dev: %s", resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(into)
}

// osvCheck asks OSV (at base) about pkgs and returns the advisories that
// concern fwdash, and how many were left out because they do not.
func osvCheck(ctx context.Context, hc *http.Client, base string, pkgs []selfPkg, fs *funcSet) ([]SelfVuln, int, error) {
	type query struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Version string `json:"version"`
	}
	qs := make([]query, len(pkgs))
	for i, p := range pkgs {
		qs[i].Package.Name, qs[i].Package.Ecosystem, qs[i].Version = p.Name, p.Eco, p.Version
	}
	body, _ := json.Marshal(map[string]any{"queries": qs})
	var batch struct {
		Results []struct {
			Vulns []struct {
				ID string `json:"id"`
			} `json:"vulns"`
		} `json:"results"`
	}
	if err := osvDo(ctx, hc, "POST", base+"/querybatch", body, &batch); err != nil {
		return nil, 0, err
	}
	if len(batch.Results) != len(pkgs) {
		return nil, 0, fmt.Errorf("OSV.dev: %d answers for %d packages", len(batch.Results), len(pkgs))
	}
	details := map[string]*osvVuln{}
	vulns := []SelfVuln{}
	skipped := 0
	for i, r := range batch.Results {
		for _, ref := range r.Vulns {
			v := details[ref.ID]
			if v == nil {
				v = &osvVuln{}
				if err := osvDo(ctx, hc, "GET", base+"/vulns/"+ref.ID, nil, v); err != nil {
					return nil, 0, err
				}
				details[ref.ID] = v
			}
			if applies(v, pkgs[i], fs) {
				vulns = append(vulns, v.toSelf(pkgs[i]))
			} else {
				skipped++
			}
		}
	}
	sort.Slice(vulns, func(i, j int) bool {
		if vulns[i].Pkg != vulns[j].Pkg {
			return vulns[i].Pkg < vulns[j].Pkg
		}
		return vulns[i].ID < vulns[j].ID
	})
	return vulns, skipped, nil
}

// selfBuild says what fwdash is made of; a new image has another one, and is
// checked at once.
func selfBuild(pkgs []selfPkg) string {
	var b strings.Builder
	for _, p := range pkgs {
		b.WriteString(p.Eco + "/" + p.Name + "@" + p.Version + "\n")
	}
	return b.String()
}

// selfInput is what fwdash is made of: this program and its image.
func selfInput() (pkgs []selfPkg, modules, deb int) {
	bi, _ := debug.ReadBuildInfo()
	return selfPackages(bi, runtime.Version(), "/var/lib/dpkg/status.d", debianEco("/etc/os-release", "/usr/lib/os-release"))
}

// selfFuncs is the functions in this program; nil when they cannot be read.
func selfFuncs() *funcSet {
	exe, err := os.Executable()
	if err == nil {
		var fs *funcSet
		if fs, err = readFuncs(exe); err == nil {
			return fs
		}
	}
	log.Printf("self check: reading fwdash's functions: %v (checking by version only)", err)
	return nil
}

// runSelfCheck checks fwdash once and keeps the result.
func (a *App) runSelfCheck(ctx context.Context) error {
	pkgs, modules, deb := selfInput()
	fs := selfFuncs()
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	vulns, skipped, err := osvCheck(cctx, a.selfHTTP, a.selfAPI, pkgs, fs)
	a.mu.Lock()
	prev := a.selfAudit
	a.mu.Unlock()
	if err != nil {
		prev.Err = err.Error()
		a.storeSelfAudit(prev)
		return err
	}
	goV := ""
	if len(pkgs) > 0 && pkgs[0].Name == "stdlib" {
		goV = pkgs[0].Version
	}
	a.setSelfAudit(SelfAudit{Checked: time.Now().UnixMilli(), Go: goV, Modules: modules, Debian: deb, Precise: fs != nil,
		Skipped: skipped, Vulns: vulns, Build: selfBuild(pkgs)})
	return nil
}

func (a *App) storeSelfAudit(au SelfAudit) {
	a.mu.Lock()
	a.selfAudit = au
	a.mu.Unlock()
	b, _ := json.Marshal(au)
	a.st.SetSetting("selfAudit", string(b))
	a.hub.Send("selfaudit", au)
}

// setSelfAudit keeps a finished check and notifies about advisories that were
// not there at the previous one.
func (a *App) setSelfAudit(au SelfAudit) {
	a.storeSelfAudit(au)
	seen := map[string]bool{}
	for _, id := range strings.Split(a.st.Setting("selfAuditSeen"), "\n") {
		seen[id] = true
	}
	var ids []string
	var fresh []SelfVuln
	for _, v := range au.Vulns {
		id := v.ID + "/" + v.Pkg
		ids = append(ids, id)
		if !seen[id] {
			fresh = append(fresh, v)
		}
	}
	a.st.SetSetting("selfAuditSeen", strings.Join(ids, "\n"))
	if len(fresh) == 0 {
		return
	}
	title := fmt.Sprintf("fwdash: %d new known vulnerabilit%s in fwdash itself", len(fresh), map[bool]string{true: "y", false: "ies"}[len(fresh) == 1])
	text := selfVulnText(fresh)
	a.notif.Fire("self_vuln", "selfvuln:"+text, title, text, false)
}

// selfPkgName is how a package is shown: the standard library as "Go".
func selfPkgName(p string) string {
	if p == "stdlib" {
		return "Go"
	}
	return p
}

func selfVulnText(list []SelfVuln) string {
	var b strings.Builder
	for i, v := range list {
		if i == selfMaxShown {
			fmt.Fprintf(&b, "… and %d more (see the advisories panel in fwdash)\n", len(list)-selfMaxShown)
			break
		}
		fmt.Fprintf(&b, "• %s %s: %s", selfPkgName(v.Pkg), v.Version, v.Title)
		if len(v.CVEs) > 0 {
			fmt.Fprintf(&b, " (%s)", strings.Join(v.CVEs, ", "))
		}
		if v.Fixed != "" {
			fmt.Fprintf(&b, " · fixed in %s", v.Fixed)
		}
		b.WriteString("\n")
	}
	b.WriteString("Rebuild fwdash to get the fixes: docker compose build --pull, then docker compose up -d.")
	return b.String()
}

// startSelfCheck loads the last result and checks fwdash once a day, at once
// when the image changed. SELF_VULN_CHECK=false switches it off.
func (a *App) startSelfCheck(ctx context.Context, on bool) {
	if !on {
		a.mu.Lock()
		a.selfAudit = SelfAudit{Off: true, Vulns: []SelfVuln{}}
		a.mu.Unlock()
		return
	}
	var saved SelfAudit
	if json.Unmarshal([]byte(a.st.Setting("selfAudit")), &saved) == nil {
		if saved.Vulns == nil {
			saved.Vulns = []SelfVuln{}
		}
		a.mu.Lock()
		a.selfAudit = saved
		a.mu.Unlock()
	}
	pkgs, _, _ := selfInput()
	wait := time.Until(time.UnixMilli(saved.Checked).Add(selfCheckEvery))
	if saved.Build != selfBuild(pkgs) || wait < 30*time.Second {
		wait = 30 * time.Second
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			wait = selfCheckEvery
			if err := a.runSelfCheck(ctx); err != nil && ctx.Err() == nil {
				log.Printf("self check: %v", err)
				wait = selfRetry
			}
		}
	}()
}
