package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGuard(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	g := newGuard(ok, "fwdash.home.example, other.lan")
	cases := []struct {
		name, method, host string
		hdr                map[string]string
		want               int
	}{
		{"page by IP", "GET", "192.168.1.248:8084", nil, 200},
		{"page by allowed name", "GET", "fwdash.home.example", nil, 200},
		{"rebinding name", "GET", "evil.example:8084", nil, 421},
		{"ipv6 host", "GET", "[fd00::1]:8084", nil, 200},
		{"own page POST", "POST", "192.168.1.248:8084", map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "http://192.168.1.248:8084"}, 200},
		{"curl POST", "POST", "127.0.0.1:8084", nil, 200},
		{"cross-site POST", "POST", "192.168.1.248:8084", map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"}, 403},
		{"other port same-site", "POST", "192.168.1.248:8084", map[string]string{"Sec-Fetch-Site": "same-site"}, 403},
		{"old browser cross origin", "POST", "192.168.1.248:8084", map[string]string{"Origin": "https://evil.example"}, 403},
		{"old browser same origin", "POST", "192.168.1.248:8084", map[string]string{"Origin": "http://192.168.1.248:8084"}, 200},
		{"null origin", "POST", "192.168.1.248:8084", map[string]string{"Origin": "null"}, 403},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, "/api/geoip", nil)
		r.Host = c.host
		for k, v := range c.hdr {
			r.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, r)
		if rec.Code != c.want {
			t.Errorf("%s: got %d, want %d", c.name, rec.Code, c.want)
		}
	}
}

func TestGuardNoFraming(t *testing.T) {
	g := newGuard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }), "")
	for _, host := range []string{"192.168.1.248:8084", "evil.example"} { // also on refused requests
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/", nil)
		r.Host = host
		g.ServeHTTP(w, r)
		if w.Header().Get("X-Frame-Options") != "DENY" || w.Header().Get("Content-Security-Policy") != "frame-ancestors 'none'" {
			t.Fatalf("framing headers missing: %v", w.Header())
		}
	}
}
