package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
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
	"os"
	"path/filepath"
	"strconv"
	"strings"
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

// webAuth makes the login. The variables (each secret also from NAME_FILE, a Docker secret):
//
//	LOCKOUT_MINUTES, LOCKOUT_DISABLED  how long to wait after 5 wrong passwords (default 1 minute; "true" = never)
//	WEB_PASSWORD                       from before 2.3.0: taken over once, when there is no password yet
func webAuth(https bool) (*auth, error) {
	lockout := time.Minute
	if v := os.Getenv("LOCKOUT_MINUTES"); v != "" {
		m, err := strconv.Atoi(v)
		if err != nil || m < 1 || m > 1440 {
			return nil, fmt.Errorf("LOCKOUT_MINUTES must be a number of minutes from 1 to 1440")
		}
		lockout = time.Duration(m) * time.Minute
	}
	if strings.EqualFold(os.Getenv("LOCKOUT_DISABLED"), "true") {
		lockout = 0
	}
	au := newAuth(env("DATA_DIR", "/data"), env("STATIC_DIR", "/static"), https, lockout)
	_, set, _ := au.now()
	pw, err := secretEnv("WEB_PASSWORD")
	if !set { // a login was asked for: do not start with an open page because its file cannot be read
		if err != nil {
			return nil, err
		}
		if pw == "" && os.Getenv("WEB_PASSWORD_FILE") != "" {
			return nil, fmt.Errorf("WEB_PASSWORD_FILE is set, but the file is empty: fill it, or remove the setting and choose a password on the page")
		}
	}
	if err := au.takeOver(pw); err != nil {
		return nil, fmt.Errorf("the password could not be saved: %v", err)
	}
	if _, set, _ := au.now(); !set {
		log.Printf("web: no password yet: open fwdash and choose one")
	}
	if !https {
		log.Printf("warning: https is off (TLS_DISABLE): the password travels unencrypted")
	}
	return au, nil
}

// webTLS gives the certificate for the page (nil = plain HTTP):
//
//	TLS_CERT_FILE, TLS_CERT_PASSWORD   a .pfx in TLS_DIR (/ssl); without one, or when it cannot be used, a self-signed certificate is made
//	TLS_DISABLE=true                   plain HTTP
//	WEB_HOSTNAME                       the name the certificate is for
//
// One chosen in the settings goes before both (owncert.go).
func webTLS() (*certStore, error) {
	hostname := strings.TrimSpace(os.Getenv("WEB_HOSTNAME"))
	own := func() (*tls.Certificate, error) {
		hosts := append([]string{hostname}, strings.FieldsFunc(os.Getenv("ALLOWED_HOSTS"), func(r rune) bool { return r == ',' || r == ' ' })...)
		c, err := selfSigned(env("DATA_DIR", "/data"), hosts)
		if err != nil {
			return nil, fmt.Errorf("https: self-signed certificate: %v", err)
		}
		fp := sha256.Sum256(c.Leaf.Raw)
		log.Printf("https: self-signed certificate (browsers will warn; SHA-256 %s)", hex.EncodeToString(fp[:]))
		return c, nil
	}
	path := ""
	switch f := strings.TrimSpace(os.Getenv("TLS_CERT_FILE")); {
	case strings.EqualFold(os.Getenv("TLS_DISABLE"), "true"):
		if f != "" {
			return nil, fmt.Errorf("TLS_DISABLE is true but TLS_CERT_FILE is set: remove one of them")
		}
		return nil, nil
	case f != "" && !filepath.IsAbs(f):
		path = filepath.Join(env("TLS_DIR", "/ssl"), f)
	default:
		path = f
	}
	certs, err := newCertStore(path, func() (string, error) { return secretEnv("TLS_CERT_PASSWORD") }, own)
	if err != nil {
		return nil, err
	}
	certs.ownPath = filepath.Join(env("DATA_DIR", "/data"), ownCertFile)
	certs.loadOwn()
	if hostname != "" {
		if c, kind := certs.inUse(); kind != "self" {
			if err := c.Leaf.VerifyHostname(hostname); err != nil {
				log.Printf("warning: the certificate is not valid for WEB_HOSTNAME %q: browsers will warn (%v)", hostname, err)
			}
		}
	}
	return certs, nil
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
			for _, ip := range ips {
				ok = ok && leaf.VerifyHostname(ip.String()) == nil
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
