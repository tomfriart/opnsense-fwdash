package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

type madeCert struct {
	key *ecdsa.PrivateKey
	c   *x509.Certificate
}

func makeCert(t *testing.T, name string, until time.Time, by *madeCert, use ...x509.ExtKeyUsage) *madeCert {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	n, _ := rand.Int(rand.Reader, big.NewInt(1<<40))
	tpl := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-90 * day), NotAfter: until, ExtKeyUsage: use, BasicConstraintsValid: true}
	if strings.Contains(name, ".") {
		tpl.DNSNames = []string{name}
	} else {
		tpl.IsCA, tpl.KeyUsage = true, x509.KeyUsageCertSign
	}
	if by == nil {
		by = &madeCert{k, tpl}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, by.c, &k.PublicKey, by.key)
	must(t, err)
	c, _ := x509.ParseCertificate(der)
	return &madeCert{k, c}
}

func (m *madeCert) pem() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.c.Raw}))
}
func (m *madeCert) keyPEM() string {
	b, _ := x509.MarshalECPrivateKey(m.key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: b}))
}

func TestReadsEveryKindOfCertificate(t *testing.T) {
	soon := time.Now().Add(90 * day)
	root := makeCert(t, "Example Root", soon, nil)
	mid := makeCert(t, "Example CA", soon, root)
	web := makeCert(t, "fwdash.example.com", soon, mid)
	other := makeCert(t, "other.example.com", soon, mid)
	pfx, err := pkcs12.Modern.Encode(web.key, web.c, []*x509.Certificate{mid.c}, "pw")
	must(t, err)
	old, err := pkcs12.LegacyDES.Encode(web.key, web.c, []*x509.Certificate{mid.c}, "pw")
	must(t, err)
	p8, _ := x509.MarshalPKCS8PrivateKey(web.key)
	for name, x := range map[string]struct {
		cert, key, pw, bad string
		chain              int
	}{
		"pfx":                     {string(pfx), "", "pw", "", 2},
		"old pfx":                 {string(old), "", "pw", "", 2},
		"pfx, wrong password":     {string(pfx), "", "no", "wrong password", 0},
		"pfx, no password":        {string(pfx), "", "", "fill it in", 0},
		"pem in one file":         {mid.pem() + web.keyPEM() + web.pem(), "", "", "", 2},
		"pem in two files":        {web.pem() + mid.pem() + root.pem(), web.keyPEM(), "", "", 3},
		"der in two files":        {string(web.c.Raw), string(p8), "", "", 1},
		"no key":                  {web.pem(), "", "", "private key is missing", 0},
		"only a key":              {web.keyPEM(), "", "", "no certificate", 0},
		"the key of another":      {web.pem(), other.keyPEM(), "", "does not belong", 0},
		"a key with a password":   {web.pem(), "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n", "", "password of its own", 0},
		"something else entirely": {"%PDF-1.7 hello", "", "", "not a certificate", 0},
		"nothing":                 {"", "", "", "no certificate", 0},
	} {
		c, err := readCert([]byte(x.cert), []byte(x.key), x.pw)
		if x.bad != "" {
			if err == nil || !strings.Contains(err.Error(), x.bad) {
				t.Errorf("%s: %v, want %q", name, err, x.bad)
			}
			continue
		}
		if err != nil || c.Leaf.Subject.CommonName != "fwdash.example.com" || len(c.Certificate) != x.chain {
			t.Errorf("%s: %v %+v", name, err, c)
			continue
		}
		if err := tryCert(c, time.Now()); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, m := range map[string]*madeCert{"expired": makeCert(t, "a.example.com", time.Now().Add(-day), nil), "not made for": makeCert(t, "a.example.com", soon, nil, x509.ExtKeyUsageClientAuth)} {
		c, err := readCert([]byte(m.pem()+m.keyPEM()), nil, "")
		must(t, err)
		if err := tryCert(c, time.Now()); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestOwnCertificateAndBack(t *testing.T) {
	d := t.TempDir()
	t.Setenv("DATA_DIR", d)
	a := testApp(t)
	var err error
	a.certs, err = webTLS()
	must(t, err)
	call := func(body string) (int, map[string]any) {
		method := "POST"
		if body == "" {
			method = "GET"
		}
		w := httptest.NewRecorder()
		a.handleCert(w, httptest.NewRequest(method, "https://fwdash.example.com:8084/api/cert", strings.NewReader(body)))
		var m map[string]any
		json.Unmarshal(w.Body.Bytes(), &m)
		return w.Code, m
	}
	if c, m := call(""); c != 200 || m["kind"] != "self" || served(t, a.certs) != "self-signed" {
		t.Fatalf("at first: %d %v", c, m)
	}
	m := makeCert(t, "fwdash.example.com", time.Now().Add(9*day), nil)
	send := func(cert, key string) string {
		b, _ := json.Marshal(map[string][]byte{"cert": []byte(cert), "key": []byte(key)})
		return string(b)
	}
	if c, r := call(send("rubbish", "")); c != 400 || served(t, a.certs) != "self-signed" {
		t.Errorf("rubbish: %d %v", c, r)
	}
	if c, r := call(send(m.pem(), m.keyPEM())); c != 200 || r["kind"] != "own" || r["fits"] != true {
		t.Errorf("your own: %d %v", c, r)
	}
	if got := served(t, a.certs); got != pfxUntil(m.c.NotAfter) {
		t.Errorf("served: %s", got)
	}
	if st, err := os.Stat(filepath.Join(d, ownCertFile)); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("the file: %v %v", st, err)
	}
	if title, text := a.certs.problem(time.Now(), 14); title != "HTTPS certificate expires soon" || !strings.Contains(text, "settings") {
		t.Errorf("the warning: %q %q", title, text)
	}
	again, err := webTLS() // a restart
	must(t, err)
	if got := served(t, again); got != pfxUntil(m.c.NotAfter) {
		t.Errorf("after a restart: %s", got)
	}
	if c, r := call(`{"self":true}`); c != 200 || r["kind"] != "self" || served(t, a.certs) != "self-signed" || a.st.Setting("certMode") != "self" {
		t.Errorf("back: %d %v", c, r)
	}
	if _, err := os.Stat(filepath.Join(d, ownCertFile)); err == nil {
		t.Error("the file with the key is still there")
	}
}

func TestSelfSignedGoesBeforeThePFXWhenChosen(t *testing.T) {
	d := certFolder(t)
	writePFX(t, d, "pw", time.Now().Add(90*day))
	_, cs := startWeb(t)
	if got := served(t, cs); got == "self-signed" {
		t.Fatal("the .pfx is not used")
	}
	must(t, cs.useSelf())
	cs.checked = time.Time{}
	if got := served(t, cs); got != "self-signed" {
		t.Errorf("served: %s", got)
	}
	cs.renewSelf(time.Now().Add(790 * day))
	if got := served(t, cs); got != "self-signed" {
		t.Errorf("after renewing: %s", got)
	}
}
