package main

// The certificate of fwdash's own page. fwdash sends the alerts, so it must not stay
// down over a .pfx: when the file is missing or cannot be opened it uses a self-signed
// certificate, and an expired one stays in use (the browser then says what is wrong).
// A corrected or renewed file is used within a minute, without a restart.

import (
	"crypto/tls"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	certCheckEvery = 50 * time.Second // checkCert comes every minute
	certFaultAfter = 2 * time.Minute  // a file that is being replaced is incomplete for a moment
	certRemind     = 7 * 24 * time.Hour
)

type certStore struct {
	path     string // the .pfx; empty = none wanted, only the self-signed certificate
	password func() (string, error)
	make     func() (*tls.Certificate, error) // the self-signed one
	ownPath  string                           // where the one from the settings is kept (owncert.go)

	mu       sync.Mutex
	custom   *tls.Certificate // from the settings: goes before everything else
	onlySelf bool             // the settings say self-signed, also when there is a .pfx
	self     *tls.Certificate
	cert     *tls.Certificate
	fromFile bool      // cert is from the .pfx, not self-signed
	fault    error     // why the file, as it is now, cannot be used
	since    time.Time // when that began
	mtime    time.Time // of the file cert is from
	checked  time.Time
}

// newCertStore loads the .pfx, or else takes the certificate own makes.
func newCertStore(path string, password func() (string, error), own func() (*tls.Certificate, error)) (*certStore, error) {
	cs := &certStore{path: path, password: password, make: own}
	cs.check(time.Now())
	if cs.cert == nil {
		c, err := own()
		if err != nil {
			return nil, err
		}
		cs.cert, cs.self = c, c
	}
	return cs, nil
}

func (cs *certStore) tlsConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: cs.get}
}

func (cs *certStore) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	cs.check(time.Now())
	cs.mu.Lock()
	defer cs.mu.Unlock()
	c, _ := cs.inUse()
	if c == nil {
		c = cs.cert
	}
	return c, nil
}

// renewSelf makes a new self-signed certificate before the old one expires, also when fwdash runs for years.
func (cs *certStore) renewSelf(now time.Time) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.self == nil || cs.self.Leaf.NotAfter.Sub(now) > 30*24*time.Hour {
		return
	}
	c, err := cs.make()
	if err != nil {
		log.Printf("warning: https: %v", err)
		return
	}
	if cs.cert == cs.self {
		cs.cert = c
	}
	cs.self = c
}

// check loads the file when it changed, and tries again as long as it cannot be used.
func (cs *certStore) check(now time.Time) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.path == "" || now.Sub(cs.checked) < certCheckEvery {
		return
	}
	cs.checked = now
	var mtime time.Time
	if st, err := os.Stat(cs.path); err == nil {
		mtime = st.ModTime()
	}
	if cs.fromFile && cs.fault == nil && mtime.Equal(cs.mtime) {
		return
	}
	c, err := cs.load()
	if err == nil && cs.fromFile && now.After(c.Leaf.NotAfter) && now.Before(cs.cert.Leaf.NotAfter) {
		err = fmt.Errorf("the certificate in the new %s expired on %s", filepath.Base(cs.path), c.Leaf.NotAfter.Format("2 Jan 2006"))
	}
	if err != nil {
		if cs.fault == nil {
			cs.since = now
		}
		if cs.fault == nil || cs.fault.Error() != err.Error() {
			log.Printf("warning: https: %v", err)
		}
		cs.fault = err
		return
	}
	cs.cert, cs.fromFile, cs.mtime, cs.fault = c, true, mtime, nil
	if until := c.Leaf.NotAfter.Format("2006-01-02"); now.After(c.Leaf.NotAfter) {
		log.Printf("warning: https: using %s, which expired on %s (browsers will warn)", filepath.Base(cs.path), until)
	} else {
		log.Printf("https: using %s (valid until %s)", filepath.Base(cs.path), until)
	}
}

func (cs *certStore) load() (*tls.Certificate, error) {
	pw, err := cs.password()
	if err != nil {
		return nil, err
	}
	return loadPFX(cs.path, pw)
}

// problem tells what is wrong with the certificate, or will be within the given days.
// The text stays the same as long as the problem does. Empty = nothing.
func (cs *certStore) problem(now time.Time, days int) (title, text string) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.custom != nil {
		until := cs.custom.Leaf.NotAfter
		date := until.Format("2 Jan 2006")
		const renew = "\nChoose the renewed one in the settings of fwdash, under Certificate."
		switch {
		case now.After(until):
			return "HTTPS certificate has expired", "Your own certificate expired on " + date + ". fwdash keeps running, but browsers warn." + renew
		case until.Sub(now) < time.Duration(days)*24*time.Hour:
			return "HTTPS certificate expires soon", "Your own certificate is valid until " + date + "." + renew
		}
		return "", ""
	}
	if cs.path == "" || cs.onlySelf {
		return "", ""
	}
	name, until := filepath.Base(cs.path), cs.cert.Leaf.NotAfter
	date := until.Format("2 Jan 2006")
	const renew = "\nPut the renewed file in the ssl folder: fwdash uses it within a minute, without a restart."
	switch {
	case cs.fault != nil && now.Sub(cs.since) < certFaultAfter:
		return "", ""
	case cs.fault != nil && cs.fromFile:
		return "HTTPS certificate cannot be used", fmt.Sprintf("%v.\nfwdash still uses the certificate it loaded before (valid until %s), but cannot after a restart. Correct %s in the ssl folder.", cs.fault, date, name)
	case cs.fault != nil:
		return "HTTPS certificate cannot be used", fmt.Sprintf("%v.\nfwdash runs with its own self-signed certificate, so browsers warn. Correct %s in the ssl folder: fwdash uses it within a minute. After a change of its password, restart fwdash.", cs.fault, name)
	case now.After(until):
		return "HTTPS certificate has expired", fmt.Sprintf("%s expired on %s. fwdash keeps running, but browsers warn.%s", name, date, renew)
	case until.Sub(now) < time.Duration(days)*24*time.Hour:
		return "HTTPS certificate expires soon", fmt.Sprintf("%s is valid until %s.%s", name, date, renew)
	}
	return "", ""
}

// checkCert looks after the certificate and tells about a problem, again after a week.
func (a *App) checkCert(cs *certStore, now time.Time) {
	cs.check(now)
	cs.renewSelf(now)
	cfg := a.notif.Settings()
	title, text := cs.problem(now, cfg.CertDays)
	// it can wait for the morning: in the quiet hours it would only be listed
	if text == "" || !cfg.Rules["cert_expiry"] || inQuiet(cfg, now) {
		return
	}
	at, told, _ := strings.Cut(a.st.Setting("certTold"), " ")
	if ms, _ := strconv.ParseInt(at, 10, 64); told == text && now.Sub(time.UnixMilli(ms)) < certRemind {
		return
	}
	if a.st.SetSetting("certTold", strconv.FormatInt(now.UnixMilli(), 10)+" "+text) == nil {
		a.notif.Fire("cert_expiry", "cert:"+text, title, text, false)
	}
}
