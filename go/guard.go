package main

import (
	"net"
	"net/http"
	"net/url"
	"strings"
)

// guard protects the dashboard, which has no login, from other web pages
// open in the same browser:
//   - cross-site writes (CSRF): a page elsewhere could otherwise POST to
//     /api/geoip, /api/pause, ... ; browsers allow such "simple" requests.
//   - DNS rebinding: a hostile domain that re-points itself to this
//     address could read and write as if it were this site; such requests
//     carry the hostile name in Host, so only known names are accepted.
type guard struct {
	next  http.Handler
	hosts map[string]bool // extra host names, lower case, without port
}

func newGuard(next http.Handler, allowed string) *guard {
	g := &guard{next: next, hosts: map[string]bool{"localhost": true}}
	for _, h := range strings.FieldsFunc(allowed, func(r rune) bool { return r == ',' || r == ' ' }) {
		g.hosts[strings.ToLower(strings.TrimSpace(h))] = true
	}
	return g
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

func (g *guard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// never inside a frame of another site: a hidden frame could trick clicks
	// (clickjacking), which the cross-site write check below cannot see
	h := w.Header()
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	if !g.hostOK(r.Host) {
		http.Error(w, "fwdash: unknown host name "+hostOnly(r.Host)+". Open fwdash by its IP address, or add this name to ALLOWED_HOSTS in docker-compose.yml.", http.StatusMisdirectedRequest)
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
	default:
		if !sameOrigin(r) {
			jsonErr(w, http.StatusForbidden, "cross-site request refused")
			return
		}
	}
	g.next.ServeHTTP(w, r)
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
