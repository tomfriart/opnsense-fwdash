package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
}

func get(t *testing.T, h http.Handler, remote, path string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("GET", "http://10.0.99.64:8084"+path, nil)
	r.RemoteAddr = remote
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestWebAllowlist(t *testing.T) {
	g := newGuard(okHandler(), "")
	if err := g.setAllow("10.0.142.161, 10.0.142.159", false); err != nil {
		t.Fatal(err)
	}
	if w := get(t, g, "192.0.2.7:5000", "/"); w.Code != 200 {
		t.Fatalf("disabled list must let everyone in, got %d", w.Code)
	}
	if err := g.setAllow("10.0.142.161, 10.0.142.159", true); err != nil {
		t.Fatal(err)
	}
	for remote, want := range map[string]int{
		"10.0.142.161:5000":          200,
		"10.0.142.159:5000":          200,
		"10.0.142.160:5000":          403,
		"172.29.0.1:5000":            403,
		"127.0.0.1:5000":             200, // the container's own checks
		"[::ffff:10.0.142.161]:5000": 200,
	} {
		if w := get(t, g, remote, "/"); w.Code != want {
			t.Errorf("%s: got %d, want %d", remote, w.Code, want)
		}
	}
	// a client cannot talk its way in with a forwarding header
	r := httptest.NewRequest("GET", "http://10.0.99.64:8084/", nil)
	r.RemoteAddr = "192.0.2.7:5000"
	r.Header.Set("X-Forwarded-For", "10.0.142.161")
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("X-Forwarded-For must be ignored, got %d", w.Code)
	}
	if err := g.setAllow("10.0.0.0/8", true); err != nil || get(t, g, "10.9.9.9:1", "/").Code != 200 {
		t.Fatal("CIDR range not accepted")
	}
	if err := g.setAllow("", true); err == nil {
		t.Fatal("enabled with an empty list must be refused (it would lock everyone out)")
	}
	if err := g.setAllow("10.0.142.300", false); err == nil {
		t.Fatal("bad address accepted")
	}
}

func TestSecurityHeaders(t *testing.T) {
	w := get(t, newGuard(okHandler(), ""), "10.0.0.5:1", "/")
	for _, h := range []string{"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"} {
		if w.Header().Get(h) == "" {
			t.Errorf("missing %s", h)
		}
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Error("page can be framed")
	}
}

func TestNoFolderListing(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "icons"), 0o755)
	os.WriteFile(filepath.Join(dir, "icons", "a.png"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html>"), 0o644)
	h := http.FileServer(noListing{http.Dir(dir)})
	if w := get(t, h, "10.0.0.5:1", "/icons/"); w.Code != 404 {
		t.Errorf("folder listed: %d", w.Code)
	}
	if w := get(t, h, "10.0.0.5:1", "/icons/a.png"); w.Code != 200 {
		t.Errorf("file not served: %d", w.Code)
	}
	if w := get(t, h, "10.0.0.5:1", "/"); w.Code != 200 {
		t.Errorf("index not served: %d", w.Code)
	}
}

func TestPinnedCertificate(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"rows":[]}`))
	}))
	defer srv.Close()
	sum := sha256.Sum256(srv.Certificate().Raw)
	good := hex.EncodeToString(sum[:])

	o := NewOPN(srv.URL, "k", "s", false)
	if err := o.PinCert(strings.ToUpper(good[:2]) + ":" + good[2:]); err != nil {
		t.Fatal(err)
	}
	var out any
	if err := o.Get(context.Background(), "/api/x", &out); err != nil {
		t.Fatalf("pinned certificate refused: %v", err)
	}
	o2 := NewOPN(srv.URL, "k", "s", true) // even with "insecure" on, a wrong pin refuses
	o2.PinCert(strings.Repeat("ab", 32))
	if err := o2.Get(context.Background(), "/api/x", &out); err == nil || !strings.Contains(err.Error(), "OPNsense changed") {
		t.Fatalf("wrong certificate accepted: %v", err)
	}
	if err := NewOPN(srv.URL, "k", "s", false).PinCert("not-hex"); err == nil {
		t.Fatal("bad fingerprint accepted")
	}
}

func TestHeaderSafeAndFileName(t *testing.T) {
	if s := headerSafe("admin\r\nX-Evil: 1"); strings.ContainsAny(s, "\r\n") {
		t.Fatalf("line break kept: %q", s)
	}
	if s := rangeName(`24h"; filename=evil.exe`); strings.ContainsAny(s, `"; .=`) || len(s) > 16 {
		t.Fatalf("file name not cleaned: %q", s)
	}
}
