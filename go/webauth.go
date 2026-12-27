package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// ---- HTTPS from a .pfx file ----

// loadPFX reads a PKCS#12 file (leaf certificate, its private key and any
// intermediate certificates) into a certificate the TLS server can use.
func loadPFX(path, password string) (*tls.Certificate, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%s is missing", filepath.Base(path))
	} else if err != nil {
		return nil, err
	}
	key, leaf, chain, err := pkcs12.DecodeChain(data, password)
	if err != nil {
		if err == pkcs12.ErrIncorrectPassword {
			return nil, fmt.Errorf("%s: wrong password (TLS_CERT_PASSWORD)", filepath.Base(path))
		}
		if strings.Contains(err.Error(), "asn1") {
			return nil, fmt.Errorf("%s is damaged, or not a .pfx file", filepath.Base(path))
		}
		return nil, fmt.Errorf("%s: %v", filepath.Base(path), err)
	}
	c := &tls.Certificate{PrivateKey: key, Leaf: leaf, Certificate: [][]byte{leaf.Raw}}
	for _, ca := range chain {
		c.Certificate = append(c.Certificate, ca.Raw)
	}
	return c, nil
}

// ---- user name and password for the page ----

// basicAuth asks for a user name and password (HTTP Basic, which is only safe
// over HTTPS) before anything else is served. The container's own health
// check, from 127.0.0.1, is let through for /api/health only, and the buttons in
// notifications for /api/act/ only.
type basicAuth struct {
	next       http.Handler
	user, pass [32]byte // hashed, so the comparison takes the same time whatever is typed

	maxFails int           // wrong passwords before the lockout
	lockout  time.Duration // how long; 0 = no lockout

	mu    sync.Mutex
	fails map[string]*failState // client address -> recent wrong attempts
}

type failState struct {
	n     int
	until time.Time // locked out until
	last  time.Time
}

const authMaxFails = 5

func newBasicAuth(next http.Handler, user, pass string) *basicAuth {
	return &basicAuth{next: next, user: sha256.Sum256([]byte(user)), pass: sha256.Sum256([]byte(pass)), fails: map[string]*failState{}, maxFails: authMaxFails, lockout: 5 * time.Minute}
}

func (b *basicAuth) check(u, p string) bool {
	uh, ph := sha256.Sum256([]byte(u)), sha256.Sum256([]byte(p))
	ok := subtle.ConstantTimeCompare(uh[:], b.user[:]) & subtle.ConstantTimeCompare(ph[:], b.pass[:])
	return ok == 1
}

func (b *basicAuth) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if r.URL.Path == "/api/health" {
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			b.next.ServeHTTP(w, r)
			return
		}
	}
	if isAct(r) { // a button in a notification has its own key (acts.go)
		b.next.ServeHTTP(w, r)
		return
	}
	u, p, ok := r.BasicAuth()
	switch b.try(host, ok, u, p) {
	case http.StatusOK:
		b.next.ServeHTTP(w, r)
		return
	case http.StatusTooManyRequests:
		w.Header().Set("Retry-After", strconv.Itoa(int(b.lockout.Seconds())))
		http.Error(w, "fwdash: too many wrong passwords from this address; try again later", http.StatusTooManyRequests)
		return
	}
	w.Header().Set("WWW-Authenticate", `Basic realm="fwdash", charset="UTF-8"`)
	http.Error(w, "fwdash: sign in", http.StatusUnauthorized)
}

// try checks one attempt and counts the wrong ones. It holds the lock all the time, so
// that guesses sent at the same time are counted one by one.
func (b *basicAuth) try(host string, given bool, user, pass string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	fs := b.fails[host]
	if b.lockout > 0 && fs != nil && time.Now().Before(fs.until) {
		return http.StatusTooManyRequests
	}
	if !given { // no credentials yet: just the browser asking
		return http.StatusUnauthorized
	}
	if b.check(user, pass) {
		delete(b.fails, host)
		return http.StatusOK
	}
	if b.lockout <= 0 {
		return http.StatusUnauthorized
	}
	if len(b.fails) > 10000 {
		b.fails = map[string]*failState{}
	}
	if fs == nil || time.Since(fs.last) > b.lockout {
		fs = &failState{}
	}
	b.fails[host] = fs
	fs.n++
	fs.last = time.Now()
	if fs.n >= b.maxFails {
		fs.until = time.Now().Add(b.lockout)
		fs.n = 0
		log.Printf("web: %s locked out for %s after %d wrong passwords", host, b.lockout, b.maxFails)
	}
	return http.StatusUnauthorized
}

// webSecurity reads the web settings from the environment (each secret also
// from NAME_FILE, a Docker secret):
//
//	WEB_USER, WEB_PASSWORD          login for the page (both or neither)
//	LOCKOUT_MINUTES, LOCKOUT_DISABLED  lockout after 5 wrong passwords (default 5 minutes; "true" = never)
//	TLS_CERT_FILE, TLS_CERT_PASSWORD   a .pfx in TLS_DIR (/ssl); without one, or when it cannot be used, a self-signed certificate is made
//	TLS_DISABLE=true                plain HTTP
//	WEB_HOSTNAME                    the name the certificate is for
//
// It returns the handler wrapped with the login (if set) and the certificate (nil = plain HTTP).
func webSecurity(next http.Handler) (http.Handler, *certStore, error) {
	user, err := secretEnv("WEB_USER")
	if err != nil {
		return nil, nil, err
	}
	pass, err := secretEnv("WEB_PASSWORD")
	if err != nil {
		return nil, nil, err
	}
	if (user == "") != (pass == "") {
		return nil, nil, fmt.Errorf("set both WEB_USER and WEB_PASSWORD, or neither")
	}
	if user == "" && (os.Getenv("WEB_USER_FILE") != "" || os.Getenv("WEB_PASSWORD_FILE") != "") {
		return nil, nil, fmt.Errorf("WEB_USER_FILE and WEB_PASSWORD_FILE are set, but the files are empty: fill them, or remove both settings to have no login")
	}
	lockout := 5 * time.Minute
	if v := os.Getenv("LOCKOUT_MINUTES"); v != "" {
		m, err := strconv.Atoi(v)
		if err != nil || m < 1 || m > 1440 {
			return nil, nil, fmt.Errorf("LOCKOUT_MINUTES must be a number of minutes from 1 to 1440")
		}
		lockout = time.Duration(m) * time.Minute
	}
	if strings.EqualFold(os.Getenv("LOCKOUT_DISABLED"), "true") {
		lockout = 0
	}
	hostname := strings.TrimSpace(os.Getenv("WEB_HOSTNAME"))

	own := func() (*tls.Certificate, error) {
		hosts := append([]string{hostname}, strings.FieldsFunc(os.Getenv("ALLOWED_HOSTS"), func(r rune) bool { return r == ',' || r == ' ' })...)
		c, err := selfSigned(env("DATA_DIR", "/data"), hosts)
		if err != nil {
			return nil, fmt.Errorf("https: self-signed certificate: %v", err)
		}
		fp := sha256.Sum256(c.Leaf.Raw)
		log.Printf("https: using a self-signed certificate (browsers will warn; SHA-256 %s)", hex.EncodeToString(fp[:]))
		return c, nil
	}
	path, tlsOff := "", strings.EqualFold(os.Getenv("TLS_DISABLE"), "true")
	switch f := strings.TrimSpace(os.Getenv("TLS_CERT_FILE")); {
	case tlsOff:
		if f != "" {
			return nil, nil, fmt.Errorf("TLS_DISABLE is true but TLS_CERT_FILE is set: remove one of them")
		}
	case f != "" && !filepath.IsAbs(f):
		path = filepath.Join(env("TLS_DIR", "/ssl"), f)
	default:
		path = f
	}
	var certs *certStore
	if !tlsOff {
		if certs, err = newCertStore(path, func() (string, error) { return secretEnv("TLS_CERT_PASSWORD") }, own); err != nil {
			return nil, nil, err
		}
		if hostname != "" && certs.fromFile {
			if err := certs.cert.Leaf.VerifyHostname(hostname); err != nil {
				log.Printf("warning: the certificate is not valid for WEB_HOSTNAME %q: browsers will warn (%v)", hostname, err)
			}
		}
	}
	if user != "" {
		if certs == nil {
			log.Printf("warning: a login is set but HTTPS is off (TLS_DISABLE): the password travels unencrypted")
		}
		ba := newBasicAuth(next, user, pass)
		ba.lockout = lockout
		next = ba
		if lockout > 0 {
			log.Printf("web: login required (user %q); %d wrong passwords lock an address out for %s", user, ba.maxFails, lockout)
		} else {
			log.Printf("web: login required (user %q); lockout is off", user)
		}
	}
	return next, certs, nil
}

// selfSigned returns a self-signed certificate kept in dir, so its fingerprint
// stays the same between restarts. It is made again when it is about to expire
// or when it does not cover one of the names.
func selfSigned(dir string, names []string) (*tls.Certificate, error) {
	crtPath, keyPath := filepath.Join(dir, "selfsigned.crt"), filepath.Join(dir, "selfsigned.key")
	dns, ips := []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" || n == "localhost" {
			continue
		}
		if ip := net.ParseIP(n); ip != nil {
			ips = append(ips, ip)
		} else {
			dns = append(dns, n)
		}
	}
	if c, err := tls.LoadX509KeyPair(crtPath, keyPath); err == nil {
		if leaf, err := x509.ParseCertificate(c.Certificate[0]); err == nil && time.Until(leaf.NotAfter) > 30*24*time.Hour {
			ok := true
			for _, n := range dns {
				ok = ok && leaf.VerifyHostname(n) == nil
			}
			if ok {
				c.Leaf = leaf
				return &c, nil
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: dns[len(dns)-1], Organization: []string{"fwdash"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(800 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, DNSNames: dns, IPAddresses: ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	crtPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		log.Printf("tls: could not keep the self-signed certificate (%v): a new one is made at every start", err)
	} else if err := os.WriteFile(crtPath, crtPEM, 0o644); err != nil {
		log.Printf("tls: could not keep the self-signed certificate (%v)", err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}
