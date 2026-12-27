package main

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// guard protects the dashboard from other web pages open in the same browser:
//   - cross-site writes (CSRF): a page elsewhere could otherwise POST to
//     /api/geoip, /api/pause, ... ; browsers allow such "simple" requests.
//   - DNS rebinding: a hostile domain that re-points itself to this
//     address could read and write as if it were this site; such requests
//     carry the hostile name in Host, so only known names are accepted.
//
// It also limits who may open fwdash at all (WEB_ALLOW, when switched on with
// WEB_ALLOW_ENABLED) and sets headers that keep the browser from framing the
// page or loading anything but fwdash's own files.
type guard struct {
	next  http.Handler
	hosts map[string]bool // extra host names, lower case, without port

	allowOn bool         // WEB_ALLOW_ENABLED=true
	allow   []*net.IPNet // WEB_ALLOW: who may open fwdash

	mu      sync.Mutex
	refused map[string]time.Time // client -> last time it was logged
}

func newGuard(next http.Handler, allowed string) *guard {
	g := &guard{next: next, hosts: map[string]bool{"localhost": true}, refused: map[string]time.Time{}}
	for _, h := range strings.FieldsFunc(allowed, func(r rune) bool { return r == ',' || r == ' ' }) {
		g.hosts[strings.ToLower(strings.TrimSpace(h))] = true
	}
	return g
}

// setAllow sets the client allowlist: IP addresses or CIDR ranges, separated by
// commas or spaces. With on=false the list is kept but not enforced.
func (g *guard) setAllow(spec string, on bool) error {
	nets, err := parseNets(spec)
	if err != nil {
		return fmt.Errorf("WEB_ALLOW: %v", err)
	}
	if on && len(nets) == 0 {
		return fmt.Errorf("WEB_ALLOW_ENABLED is true but WEB_ALLOW is empty: nobody could open fwdash")
	}
	g.allow, g.allowOn = nets, on
	return nil
}

// parseNets reads "10.0.142.161, 10.0.0.0/24" into networks (a single IP is a /32 or /128).
func parseNets(spec string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, p := range strings.FieldsFunc(spec, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		if !strings.Contains(p, "/") {
			ip := net.ParseIP(p)
			if ip == nil {
				return nil, fmt.Errorf("%q is not an IP address or CIDR range", p)
			}
			bits := 128
			if ip.To4() != nil {
				ip, bits = ip.To4(), 32
			}
			out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		_, n, err := net.ParseCIDR(p)
		if err != nil {
			return nil, fmt.Errorf("%q is not an IP address or CIDR range", p)
		}
		out = append(out, n)
	}
	return out, nil
}

// clientAllowed checks the connection's own address. X-Forwarded-For is not
// used: any client can send it.
func (g *guard) clientAllowed(remote string) (bool, string) {
	if !g.allowOn {
		return true, ""
	}
	h, _, err := net.SplitHostPort(remote)
	if err != nil {
		h = remote
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return false, h
	}
	if ip.IsLoopback() {
		return true, h // the container's own health checks
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	for _, n := range g.allow {
		if n.Contains(ip) {
			return true, h
		}
	}
	return false, h
}

func (g *guard) noteRefused(client string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if time.Since(g.refused[client]) < time.Hour {
		return
	}
	if len(g.refused) > 10000 { // many spoofed or scanning clients: forget the old ones
		g.refused = map[string]time.Time{}
	}
	g.refused[client] = time.Now()
	log.Printf("web: refused %s: not in WEB_ALLOW", client)
}

// securityHeaders: no framing (clickjacking), no MIME sniffing, no referrer leaking
// the fwdash address, and only fwdash's own scripts, styles, data and images.
func securityHeaders(h http.Header) {
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; manifest-src 'self'; worker-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types fwdash")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
}

func hostOnly(hostport string) string {
	h := hostport
	if hh, _, err := net.SplitHostPort(hostport); err == nil {
		h = hh
	}
	return strings.ToLower(strings.Trim(h, "[]"))
}

func (g *guard) hostOK(hostport string) bool {
	h := hostOnly(hostport)
	return net.ParseIP(h) != nil || g.hosts[h]
}

func (g *guard) ServeHTTP(w http.ResponseWriter, r *http.Request) { g.before(g.next).ServeHTTP(w, r) }

// before puts the checks in front of any handler.
func (g *guard) before(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { g.serve(next, w, r) })
}

func (g *guard) serve(next http.Handler, w http.ResponseWriter, r *http.Request) {
	securityHeaders(w.Header())
	if ok, client := g.clientAllowed(r.RemoteAddr); !ok {
		g.noteRefused(client)
		http.Error(w, "fwdash: this address may not open fwdash (WEB_ALLOW)", http.StatusForbidden)
		return
	}
	if !g.hostOK(r.Host) {
		http.Error(w, "fwdash: unknown host name "+hostOnly(r.Host)+". Open fwdash by its IP address, or add this name to ALLOWED_HOSTS in docker-compose.yml.", http.StatusMisdirectedRequest)
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
	default:
		if !sameOrigin(r) && !isAct(r) { // a button in a notification has its own key (acts.go)
			jsonErr(w, http.StatusForbidden, "cross-site request refused")
			return
		}
	}
	next.ServeHTTP(w, r)
}

// sameOrigin accepts requests from this page, and from tools like curl that
// send neither header; it refuses anything a browser marks as from elsewhere.
func sameOrigin(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "none":
		return true
	case "":
	default: // cross-site, same-site (another port or subdomain)
		return false
	}
	o := r.Header.Get("Origin")
	if o == "" || o == "null" {
		return o == ""
	}
	u, err := url.Parse(o)
	return err == nil && strings.EqualFold(u.Host, r.Host)
}
