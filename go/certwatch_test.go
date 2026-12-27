package main

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const day = 24 * time.Hour

// certFolder is the ssl folder, with fwdash set to use fwdash.pfx in it (password "pw") and a login.
func certFolder(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	t.Setenv("DATA_DIR", t.TempDir())
	t.Setenv("TLS_DIR", d)
	t.Setenv("TLS_CERT_FILE", "fwdash.pfx")
	t.Setenv("TLS_CERT_PASSWORD", "pw")
	t.Setenv("WEB_USER", "sam")
	t.Setenv("WEB_PASSWORD", "hunter2")
	return d
}

func damage(t *testing.T, dir string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "fwdash.pfx"), []byte("half a file"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func startWeb(t *testing.T) (http.Handler, *certStore) {
	t.Helper()
	cs, err := webTLS()
	if err != nil || cs == nil {
		t.Fatalf("fwdash does not start: %v", err)
	}
	h, err := webAuth(true)
	if err != nil {
		t.Fatalf("fwdash does not start: %v", err)
	}
	h.next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	return h, cs
}

// served names the certificate a browser gets: "pfx until <date>" or "self-signed".
func served(t *testing.T, cs *certStore) string {
	t.Helper()
	c, err := cs.get(nil)
	if err != nil || c == nil {
		t.Fatalf("no certificate: %v", err)
	}
	if o := c.Leaf.Subject.Organization; len(o) == 1 && o[0] == "fwdash" {
		return "self-signed"
	}
	return "pfx until " + c.Leaf.NotAfter.Format("2006-01-02")
}

func pfxUntil(at time.Time) string { return "pfx until " + at.UTC().Format("2006-01-02") }

// fwdash sends the alerts: it must not stay down over its certificate.
func TestStartsWhateverIsWrongWithThePFX(t *testing.T) {
	for name, c := range map[string]struct {
		prepare func(t *testing.T, dir string)
		want    string
	}{
		"missing":        {func(*testing.T, string) {}, "self-signed"},
		"damaged":        {func(t *testing.T, d string) { damage(t, d) }, "self-signed"},
		"wrong password": {func(t *testing.T, d string) { writePFX(t, d, "other", time.Now().Add(90*day)) }, "self-signed"},
		"unreadable password": {func(t *testing.T, d string) {
			writePFX(t, d, "pw", time.Now().Add(90*day))
			t.Setenv("TLS_CERT_PASSWORD", "")
			t.Setenv("TLS_CERT_PASSWORD_FILE", filepath.Join(d, "nothing here"))
		}, "self-signed"},
		// the browser then says what is wrong: expired
		"expired": {func(t *testing.T, d string) { writePFX(t, d, "pw", time.Now().Add(-3*day)) }, pfxUntil(time.Now().Add(-3 * day))},
	} {
		t.Run(name, func(t *testing.T) {
			d := certFolder(t)
			c.prepare(t, d)
			h, cs := startWeb(t)
			if s := served(t, cs); s != c.want {
				t.Errorf("serves %s, want %s", s, c.want)
			}
			srv := httptest.NewUnstartedServer(h)
			srv.TLS = cs.tlsConfig()
			srv.StartTLS()
			defer srv.Close()
			cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
			r, err := cl.Get(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			r.Body.Close()
			if r.StatusCode != 401 {
				t.Errorf("without a login: %d", r.StatusCode)
			}
		})
	}
}

func TestCorrectedPFXIsUsedWithoutARestart(t *testing.T) {
	for name, prepare := range map[string]func(dir string){
		"was missing":            func(string) {},
		"was damaged":            func(d string) { damage(t, d) },
		"had the wrong password": func(d string) { writePFX(t, d, "other", time.Now().Add(90*day)) },
		"was expired":            func(d string) { writePFX(t, d, "pw", time.Now().Add(-3*day)) },
	} {
		t.Run(name, func(t *testing.T) {
			d := certFolder(t)
			prepare(d)
			_, cs := startWeb(t)
			until := time.Now().Add(365 * day)
			writePFX(t, d, "pw", until)
			cs.check(time.Now().Add(2 * time.Minute))
			if s := served(t, cs); s != pfxUntil(until) {
				t.Fatalf("serves %s", s)
			}
		})
	}
}

func TestBadPFXDoesNotReplaceAGoodOne(t *testing.T) {
	for name, spoil := range map[string]func(dir string){
		"deleted": func(d string) { os.Remove(filepath.Join(d, "fwdash.pfx")) },
		"damaged": func(d string) { damage(t, d) },
		"expired": func(d string) { writePFX(t, d, "pw", time.Now().Add(-3*day)) },
	} {
		t.Run(name, func(t *testing.T) {
			d, until := certFolder(t), time.Now().Add(90*day)
			writePFX(t, d, "pw", until)
			_, cs := startWeb(t)
			spoil(d)
			cs.check(time.Now().Add(2 * time.Minute))
			if s := served(t, cs); s != pfxUntil(until) {
				t.Fatalf("serves %s", s)
			}
		})
	}
}

// alerts runs checkCert every minute from "from" for "length" and gives what was sent.
func alerts(t *testing.T, a *App, cs *certStore, from time.Time, length time.Duration) string {
	t.Helper()
	for d := time.Duration(0); d <= length; d += time.Minute {
		a.checkCert(cs, from.Add(d))
	}
	return wanTexts(t, a)
}

func certApp(t *testing.T) *App {
	a := testApp(t)
	a.notif.cfg.QuietOff = true
	return a
}

func TestCertificateAlert(t *testing.T) {
	for name, c := range map[string]struct {
		prepare func(t *testing.T, dir string)
		want    string // part of the only alert; empty = no alert
	}{
		"fine":           {func(t *testing.T, d string) { writePFX(t, d, "pw", time.Now().Add(90*day)) }, ""},
		"expires soon":   {func(t *testing.T, d string) { writePFX(t, d, "pw", time.Now().Add(10*day)) }, time.Now().Add(10 * day).Format("2 Jan 2006")},
		"expired":        {func(t *testing.T, d string) { writePFX(t, d, "pw", time.Now().Add(-3*day)) }, "expired on " + time.Now().Add(-3*day).Format("2 Jan 2006")},
		"missing":        {func(t *testing.T, _ string) {}, "self-signed"},
		"wrong password": {func(t *testing.T, d string) { writePFX(t, d, "other", time.Now().Add(90*day)) }, "wrong password"},
		"none wanted":    {func(t *testing.T, _ string) { t.Setenv("TLS_CERT_FILE", "") }, ""},
	} {
		t.Run(name, func(t *testing.T) {
			d, a := certFolder(t), certApp(t)
			c.prepare(t, d)
			_, cs := startWeb(t)
			got := alerts(t, a, cs, time.Now(), 2*time.Hour)
			if n := a.st.CountNotifications(); (c.want == "") != (n == 0) || n > 1 || !strings.Contains(got, c.want) {
				t.Fatalf("%d alerts: %q", n, got)
			}
		})
	}
}

// While a renewed file is copied it is missing or incomplete for a moment.
func TestNoAlertWhileTheFileIsReplaced(t *testing.T) {
	d, a := certFolder(t), certApp(t)
	writePFX(t, d, "pw", time.Now().Add(90*day))
	_, cs := startWeb(t)
	now := time.Now()
	damage(t, d)
	a.checkCert(cs, now.Add(2*time.Minute))
	writePFX(t, d, "pw", time.Now().Add(365*day))
	if got := alerts(t, a, cs, now.Add(3*time.Minute), 10*time.Minute); got != "" {
		t.Fatalf("alert: %q", got)
	}
}

func TestLostPFXIsToldBeforeTheRestart(t *testing.T) {
	d, a := certFolder(t), certApp(t)
	p := writePFX(t, d, "pw", time.Now().Add(90*day))
	_, cs := startWeb(t)
	os.Remove(p)
	if got := alerts(t, a, cs, time.Now(), 10*time.Minute); !strings.Contains(got, "fwdash.pfx") {
		t.Fatalf("alert: %q", got)
	}
}

func TestCertificateAlertRepeatsWeekly(t *testing.T) {
	d, a := certFolder(t), certApp(t)
	writePFX(t, d, "pw", time.Now().Add(-3*day))
	_, cs := startWeb(t)
	now := time.Now()
	count := func(at time.Time) int64 {
		a.checkCert(cs, at)
		a.notif = NewNotifier(a.st, NewHub()) // a restart does not start again from zero
		a.notif.cfg.QuietOff = true
		a.st.db.Exec(`UPDATE notifications SET ts=0`) // long ago for the notifier, which looks at the real clock
		return a.st.CountNotifications()
	}
	for _, c := range []struct {
		after time.Duration
		want  int64
	}{{0, 1}, {time.Hour, 1}, {3 * day, 1}, {8 * day, 2}, {9 * day, 2}} {
		if n := count(now.Add(c.after)); n != c.want {
			t.Fatalf("after %s: %d alerts, want %d", c.after, n, c.want)
		}
	}
}

// Not urgent: in the quiet hours it waits, instead of only being listed.
func TestCertificateAlertWaitsForTheMorning(t *testing.T) {
	d, a := certFolder(t), certApp(t)
	writePFX(t, d, "pw", time.Now().Add(-3*day))
	_, cs := startWeb(t)
	a.notif.cfg.QuietOff = false
	now := time.Now()
	a.notif.cfg.QuietFrom, a.notif.cfg.QuietTo = now.Add(-time.Hour).Format("15:04"), now.Add(time.Hour).Format("15:04")
	a.checkCert(cs, now)
	if n := a.st.CountNotifications(); n != 0 {
		t.Fatal("alert in the quiet hours")
	}
	a.notif.cfg.QuietOff = true // the quiet hours are over
	a.checkCert(cs, now.Add(2*time.Hour))
	if n := a.st.CountNotifications(); n != 1 {
		t.Fatalf("%d alerts in the morning", n)
	}
}
