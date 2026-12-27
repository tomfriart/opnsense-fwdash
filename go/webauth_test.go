package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"path/filepath"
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
	cfg, err := webTLS()
	if err != nil || cfg == nil {
		t.Fatalf("no self-signed fallback: %v", err)
	}
	t.Setenv("TLS_DISABLE", "true")
	if cfg, _ := webTLS(); cfg != nil {
		t.Fatal("TLS_DISABLE ignored")
	}
}
