package main

// Your own certificate for the page, chosen in the settings: checked, kept in
// DATA_DIR/owncert.pem, and used at once. Without one, fwdash uses the file named by
// TLS_CERT_FILE, or else the certificate it makes itself.

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

const ownCertFile = "owncert.pem"

// readCert makes a certificate of an uploaded .pfx/.p12, or of PEM or DER files.
func readCert(cert, key []byte, password string) (*tls.Certificate, error) {
	var keys []any
	var certs []*x509.Certificate
	addKey := func(der []byte) error {
		if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
			keys = append(keys, k)
		} else if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
			keys = append(keys, k)
		} else if k, err := x509.ParseECPrivateKey(der); err == nil {
			keys = append(keys, k)
		} else {
			return errors.New("the private key cannot be read")
		}
		return nil
	}
	for i, data := range [][]byte{cert, key} {
		if len(data) == 0 {
			continue
		}
		if bytes.Contains(data, []byte("-----BEGIN ")) {
			for rest := data; ; {
				var p *pem.Block
				if p, rest = pem.Decode(rest); p == nil {
					break
				}
				switch {
				case p.Type == "CERTIFICATE":
					c, err := x509.ParseCertificate(p.Bytes)
					if err != nil {
						return nil, fmt.Errorf("the certificate cannot be read: %v", err)
					}
					certs = append(certs, c)
				case p.Type == "ENCRYPTED PRIVATE KEY" || p.Headers["DEK-Info"] != "":
					return nil, errors.New("this private key has a password of its own, which fwdash cannot open. Use a .pfx file, or a key without a password")
				case strings.HasSuffix(p.Type, "PRIVATE KEY"):
					if err := addKey(p.Bytes); err != nil {
						return nil, err
					}
				}
			}
			continue
		}
		if cs, err := x509.ParseCertificates(data); err == nil && len(cs) > 0 {
			certs = append(certs, cs...)
			continue
		}
		if addKey(data) == nil {
			continue
		}
		if i == 1 {
			return nil, errors.New("the private key cannot be read")
		}
		k, leaf, chain, err := pkcs12.DecodeChain(data, password)
		switch {
		case errors.Is(err, pkcs12.ErrIncorrectPassword) && password == "":
			return nil, errors.New("this file has a password: fill it in")
		case errors.Is(err, pkcs12.ErrIncorrectPassword):
			return nil, errors.New("wrong password for this file")
		case err != nil:
			return nil, errors.New("this is not a certificate that fwdash can read: use a .pfx, .p12 or .pem file")
		}
		keys = append(keys, k)
		certs = append(append(certs, leaf), chain...)
	}
	switch {
	case len(certs) == 0:
		return nil, errors.New("there is no certificate in this file")
	case len(keys) == 0:
		return nil, errors.New("the private key is missing: choose its file too, or use a .pfx file")
	}
	for _, k := range keys {
		s, ok := k.(crypto.Signer)
		if !ok {
			continue
		}
		pub, ok := s.Public().(interface{ Equal(crypto.PublicKey) bool })
		if !ok {
			continue
		}
		for _, leaf := range certs {
			if !pub.Equal(leaf.PublicKey) {
				continue
			}
			out := &tls.Certificate{PrivateKey: k, Leaf: leaf, Certificate: [][]byte{leaf.Raw}}
			// the ones that signed it, each after the one it signed
			for at, n := leaf, 0; n < 10 && !bytes.Equal(at.RawIssuer, at.RawSubject); n++ {
				var up *x509.Certificate
				for _, c := range certs {
					if bytes.Equal(c.RawSubject, at.RawIssuer) && at.CheckSignatureFrom(c) == nil {
						up = c
					}
				}
				if up == nil {
					break
				}
				out.Certificate = append(out.Certificate, up.Raw)
				at = up
			}
			return out, nil
		}
	}
	return nil, errors.New("the private key does not belong to this certificate")
}

// tryCert makes a real connection with the certificate, inside fwdash.
func tryCert(c *tls.Certificate, now time.Time) error {
	if now.After(c.Leaf.NotAfter) {
		return fmt.Errorf("this certificate expired on %s", c.Leaf.NotAfter.Format("2 Jan 2006"))
	}
	if now.Before(c.Leaf.NotBefore) {
		return fmt.Errorf("this certificate is only valid from %s", c.Leaf.NotBefore.Format("2 Jan 2006 15:04"))
	}
	if len(c.Leaf.ExtKeyUsage) > 0 {
		web := false
		for _, u := range c.Leaf.ExtKeyUsage {
			web = web || u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny
		}
		if !web {
			return errors.New("this certificate is not made for a web server")
		}
	}
	x, y := net.Pipe()
	defer x.Close()
	defer y.Close()
	dl := time.Now().Add(10 * time.Second)
	x.SetDeadline(dl)
	y.SetDeadline(dl)
	srv := make(chan error, 1)
	go func() {
		srv <- tls.Server(x, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{*c}}).Handshake()
		x.Close()
	}()
	cerr := tls.Client(y, &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}).Handshake() //nolint:gosec // only whether it works
	y.Close()
	if err := <-srv; err != nil && cerr != nil {
		return fmt.Errorf("a browser could not connect with this certificate: %v", err)
	}
	return cerr
}

func certPEM(c *tls.Certificate) ([]byte, error) {
	var b bytes.Buffer
	for _, der := range c.Certificate {
		pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	k, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		return nil, err
	}
	pem.Encode(&b, &pem.Block{Type: "PRIVATE KEY", Bytes: k})
	return b.Bytes(), nil
}

// loadOwn takes the certificate that was chosen in the settings.
func (cs *certStore) loadOwn() {
	b, err := os.ReadFile(cs.ownPath)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var c *tls.Certificate
	if err == nil {
		c, err = readCert(b, nil, "")
	}
	if err != nil {
		log.Printf("warning: https: your own certificate cannot be used: %v", err)
		return
	}
	cs.mu.Lock()
	cs.custom = c
	cs.mu.Unlock()
	log.Printf("https: using your own certificate from the settings (valid until %s)", c.Leaf.NotAfter.Format("2006-01-02"))
}

func (cs *certStore) setOwn(c *tls.Certificate) error {
	b, err := certPEM(c)
	if err == nil {
		err = writePrivate(cs.ownPath, b)
	}
	if err != nil {
		return err
	}
	cs.mu.Lock()
	cs.custom, cs.onlySelf = c, false
	cs.mu.Unlock()
	log.Printf("https: using your own certificate from the settings (valid until %s)", c.Leaf.NotAfter.Format("2006-01-02"))
	return nil
}

func (cs *certStore) useSelf() error {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.self == nil {
		c, err := cs.make()
		if err != nil {
			return err
		}
		cs.self = c
	}
	if err := os.Remove(cs.ownPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	cs.custom, cs.onlySelf = nil, true
	log.Printf("https: back to the self-signed certificate")
	return nil
}

// inUse gives the certificate a browser gets now, and where it is from. The caller has the lock.
func (cs *certStore) inUse() (*tls.Certificate, string) {
	switch {
	case cs.custom != nil:
		return cs.custom, "own"
	case cs.fromFile && !cs.onlySelf:
		return cs.cert, "file"
	}
	return cs.self, "self"
}

func namesOf(c *x509.Certificate) []string {
	out := append([]string{}, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		if !ip.IsLoopback() {
			out = append(out, ip.String())
		}
	}
	if len(out) > 1 && out[0] == "localhost" {
		out = out[1:]
	}
	return out
}

func issuerOf(c *x509.Certificate) string {
	n := c.Issuer
	if len(n.Organization) > 0 && n.CommonName != "" && n.Organization[0] != n.CommonName {
		return n.Organization[0] + ", " + n.CommonName
	}
	if n.CommonName != "" {
		return n.CommonName
	}
	return strings.Join(n.Organization, ", ")
}

// handleCert: GET tells about the certificate; POST {cert, key, password} uses your own, {"self":true} goes back.
func (a *App) handleCert(w http.ResponseWriter, r *http.Request) {
	cs := a.certs
	if cs == nil {
		if r.Method == http.MethodPost {
			jsonErr(w, 400, "https is off (TLS_DISABLE)")
			return
		}
		writeJSON(w, map[string]string{"kind": "off"})
		return
	}
	if r.Method == http.MethodPost {
		var q struct {
			Cert     []byte `json:"cert"` // base64
			Key      []byte `json:"key"`
			Password string `json:"password"`
			Self     bool   `json:"self"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&q); err != nil {
			jsonErr(w, 400, "this file is too large, or could not be sent")
			return
		}
		var err error
		if q.Self {
			if err = cs.useSelf(); err == nil {
				err = a.st.SetSetting("certMode", "self")
			}
		} else {
			var c *tls.Certificate
			if c, err = readCert(q.Cert, q.Key, q.Password); err == nil {
				err = tryCert(c, time.Now())
			}
			if err != nil {
				jsonErr(w, 400, err.Error())
				return
			}
			if err = cs.setOwn(c); err == nil {
				err = a.st.SetSetting("certMode", "")
			}
		}
		if err != nil {
			jsonErr(w, 500, "not saved: "+err.Error())
			return
		}
	}
	cs.mu.Lock()
	c, kind := cs.inUse()
	file := ""
	if cs.path != "" {
		file = filepath.Base(cs.path)
	}
	cs.mu.Unlock()
	host := hostOnly(r.Host)
	writeJSON(w, map[string]any{"kind": kind, "names": namesOf(c.Leaf), "from": issuerOf(c.Leaf), "until": c.Leaf.NotAfter.UnixMilli(),
		"file": file, "fits": c.Leaf.VerifyHostname(host) == nil, "host": host})
}
