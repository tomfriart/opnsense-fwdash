package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func writePFX(t *testing.T, dir, pass string, expires time.Time) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fwdash.example.lan"},
		DNSNames: []string{"fwdash.example.lan"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: expires}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	data, err := pkcs12.Modern.Encode(key, leaf, nil, pass)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "fwdash.pfx")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadPFX(t *testing.T) {
	d := t.TempDir()
	p := writePFX(t, d, "s3cret", time.Now().Add(24*time.Hour))
	c, err := loadPFX(p, "s3cret")
	if err != nil || c.Leaf.VerifyHostname("fwdash.example.lan") != nil {
		t.Fatalf("load: %v", err)
	}
	if _, err := loadPFX(p, "wrong"); err == nil {
		t.Fatal("wrong password accepted")
	}
}

func TestHTTPSAndLogin(t *testing.T) {
	d := t.TempDir()
	p := writePFX(t, d, "pw", time.Now().Add(24*time.Hour))
	t.Setenv("TLS_DIR", d)
	t.Setenv("TLS_CERT_FILE", "fwdash.pfx")
	t.Setenv("TLS_CERT_PASSWORD", "pw")
	t.Setenv("WEB_USER", "sam")
	t.Setenv("WEB_PASSWORD", "hunter2")
	_ = p
	h, cfg, err := webSecurity(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("hi")) }))
	if err != nil || cfg == nil {
		t.Fatalf("webSecurity: %v", err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = cfg.tlsConfig()
	srv.StartTLS()
	defer srv.Close()
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	get := func(u, pw string) int {
		req, _ := http.NewRequest("GET", srv.URL+"/", nil)
		if u != "" {
			req.SetBasicAuth(u, pw)
		}
		r, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}
	if get("", "") != 401 {
		t.Fatal("page open without login")
	}
	if get("sam", "hunter2") != 200 {
		t.Fatal("right login refused")
	}
	for i := 0; i < authMaxFails; i++ {
		if get("sam", "nope") != 401 {
			t.Fatal("wrong password accepted")
		}
	}
	if get("sam", "hunter2") != 429 {
		t.Fatal("no lockout after repeated wrong passwords")
	}
}

func TestLoginNeedsBoth(t *testing.T) {
	t.Setenv("WEB_USER", "sam")
	t.Setenv("WEB_PASSWORD", "")
	if _, _, err := webSecurity(http.NotFoundHandler()); err == nil {
		t.Fatal("user without password accepted")
	}
}

func TestSelfSignedKeptAndRenewed(t *testing.T) {
	d := t.TempDir()
	a, err := selfSigned(d, []string{"fwdash.example.lan", "10.0.0.5"})
	if err != nil || a.Leaf.VerifyHostname("fwdash.example.lan") != nil || a.Leaf.VerifyHostname("10.0.0.5") != nil {
		t.Fatalf("selfSigned: %v", err)
	}
	b, _ := selfSigned(d, []string{"fwdash.example.lan", "10.0.0.5"})
	if string(a.Leaf.Raw) != string(b.Leaf.Raw) {
		t.Fatal("the certificate changed between starts")
	}
	c, _ := selfSigned(d, []string{"other.example.lan"})
	if c.Leaf.VerifyHostname("other.example.lan") != nil {
		t.Fatal("a new name was not added")
	}
}

func TestStartsSelfSignedWithoutCert(t *testing.T) {
	t.Setenv("DATA_DIR", t.TempDir())
	t.Setenv("TLS_CERT_FILE", "")
	_, cfg, err := webSecurity(http.NotFoundHandler())
	if err != nil || cfg == nil {
		t.Fatalf("no self-signed fallback: %v", err)
	}
	t.Setenv("TLS_DISABLE", "true")
	if _, cfg, _ := webSecurity(http.NotFoundHandler()); cfg != nil {
		t.Fatal("TLS_DISABLE ignored")
	}
}

func TestSecretFilesAndLockoutSettings(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "u"), []byte("sam\n"), 0o600)
	os.WriteFile(filepath.Join(d, "p"), []byte("pw\n"), 0o600)
	t.Setenv("TLS_DISABLE", "true")
	t.Setenv("WEB_USER_FILE", filepath.Join(d, "u"))
	t.Setenv("WEB_PASSWORD_FILE", filepath.Join(d, "p"))
	t.Setenv("LOCKOUT_DISABLED", "true")
	h, _, err := webSecurity(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ { // never locked out
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/", nil)
		req.SetBasicAuth("sam", "bad")
		h.ServeHTTP(rec, req)
		if rec.Code != 401 {
			t.Fatalf("attempt %d: %d", i, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	req.SetBasicAuth("sam", "pw")
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("secret-file login refused: %d", rec.Code)
	}
	t.Setenv("LOCKOUT_DISABLED", "")
	t.Setenv("LOCKOUT_MINUTES", "0")
	if _, _, err := webSecurity(http.NotFoundHandler()); err == nil {
		t.Fatal("LOCKOUT_MINUTES=0 accepted")
	}
}

// Whoever points WEB_USER_FILE at a file wants a login: empty files must not open
// the page to everyone.
func TestEmptyLoginFilesAreRefused(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "empty")
	os.WriteFile(empty, []byte("\n"), 0o600)
	t.Setenv("TLS_DISABLE", "true")
	t.Setenv("WEB_USER_FILE", empty)
	t.Setenv("WEB_PASSWORD_FILE", empty)
	if _, _, err := webSecurity(http.NotFoundHandler()); err == nil {
		t.Fatal("empty login files: started without a login")
	}
}

// Guesses sent all at once must not all be tried before the lockout starts.
func TestLockoutHoldsAgainstParallelGuesses(t *testing.T) {
	b := newBasicAuth(http.NotFoundHandler(), "sam", "right")
	var tried atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 300 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest("GET", "/", nil)
			req.SetBasicAuth("sam", "wrong")
			rec := httptest.NewRecorder()
			<-start
			b.ServeHTTP(rec, req)
			if rec.Code == http.StatusUnauthorized {
				tried.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if n := tried.Load(); n != authMaxFails {
		t.Fatalf("%d guesses were tried, at most %d allowed", n, authMaxFails)
	}
}
