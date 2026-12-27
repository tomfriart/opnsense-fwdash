package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type visitor struct {
	fwd []string // X-Forwarded-For
	t   *testing.T
	h   http.Handler
	ck  map[string]string
	ip  string
}

func (v *visitor) do(method, path, body string) *httptest.ResponseRecorder {
	v.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if v.ip != "" {
		r.RemoteAddr = v.ip + ":1234"
	}
	if v.fwd != nil {
		r.Header["X-Forwarded-For"] = v.fwd
	}
	for k, x := range v.ck {
		r.AddCookie(&http.Cookie{Name: k, Value: x})
	}
	w := httptest.NewRecorder()
	v.h.ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		if v.ck == nil {
			v.ck = map[string]string{}
		}
		if v.ck[c.Name] = c.Value; c.MaxAge < 0 {
			delete(v.ck, c.Name)
		}
	}
	return w
}

func testAuth(t *testing.T, https bool) (*auth, string) {
	t.Helper()
	d, s := t.TempDir(), t.TempDir()
	must(t, os.WriteFile(filepath.Join(s, "login.html"), []byte("the sign-in page"), 0o600))
	au := newAuth(d, s, https, time.Minute)
	au.next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("inside " + r.URL.Path)) })
	return au, d
}

func want(t *testing.T, what string, w *httptest.ResponseRecorder, code int, has string) {
	t.Helper()
	if w.Code != code || !strings.Contains(w.Body.String(), has) {
		t.Errorf("%s: %d %q, want %d %q", what, w.Code, w.Body.String(), code, has)
	}
}

func TestFirstPasswordThenSignIn(t *testing.T) {
	au, d := testAuth(t, true)
	v := &visitor{t: t, h: au}
	want(t, "the page", v.do("GET", "/", ""), 401, "the sign-in page")
	want(t, "data", v.do("GET", "/api/state", ""), 401, "Sign in again")
	want(t, "a script", v.do("GET", "/js/main.js", ""), 401, "")
	want(t, "the style of the sign-in page", v.do("GET", "/app.css", ""), 200, "inside")
	want(t, "an icon", v.do("GET", "/icons/icon.svg", ""), 200, "inside")
	want(t, "around the icons", v.do("GET", "/icons/..%2f..%2fjs/main.js", ""), 401, "")
	want(t, "is there one", v.do("GET", "/api/auth/state", ""), 200, `"set":false`)
	want(t, "signing in without one", v.do("POST", "/api/auth/login", `{"password":""}`), 409, "")
	want(t, "too short", v.do("POST", "/api/auth/setup", `{"new":"seven77"}`), 400, "at least 8")
	w := v.do("POST", "/api/auth/setup", `{"new":"correct horse"}`)
	want(t, "the first password", w, 200, "ok")
	if c := w.Header().Get("Set-Cookie"); !strings.HasPrefix(c, "__Host-fwdash=") || !strings.Contains(c, "HttpOnly") || !strings.Contains(c, "Secure") || !strings.Contains(c, "SameSite=Lax") || strings.Contains(c, "Max-Age") {
		t.Errorf("cookie: %s", c)
	}
	want(t, "signed in", v.do("GET", "/api/state", ""), 200, "inside /api/state")
	other := &visitor{t: t, h: au, ip: "192.0.2.9"}
	want(t, "someone else cannot choose one", other.do("POST", "/api/auth/setup", `{"new":"mine all mine"}`), 409, "already")
	want(t, "wrong", other.do("POST", "/api/auth/login", `{"password":"correct horsf"}`), 403, "Wrong password")
	want(t, "still outside", other.do("GET", "/api/state", ""), 401, "")
	w = other.do("POST", "/api/auth/login", `{"password":"correct horse","stay":true}`)
	want(t, "right", w, 200, "ok")
	if !strings.Contains(w.Header().Get("Set-Cookie"), "Max-Age=7776000") {
		t.Errorf("staying signed in: %s", w.Header().Get("Set-Cookie"))
	}
	b, _ := os.ReadFile(filepath.Join(d, "auth.json"))
	st, _ := os.Stat(filepath.Join(d, "auth.json"))
	if bytes.Contains(b, []byte("correct")) || st.Mode().Perm() != 0o600 {
		t.Errorf("auth.json: %v %s", st.Mode(), b)
	}
	for k, x := range other.ck { // a cookie that was changed
		other.ck[k] = "9" + x
	}
	want(t, "a forged session", other.do("GET", "/api/state", ""), 401, "")
	v.do("POST", "/api/auth/logout", "{}")
	want(t, "signed out", v.do("GET", "/api/state", ""), 401, "")
}

func TestNewPasswordSignsTheOthersOut(t *testing.T) {
	au, d := testAuth(t, false)
	me, other := &visitor{t: t, h: au}, &visitor{t: t, h: au, ip: "192.0.2.9"}
	me.do("POST", "/api/auth/setup", `{"new":"first password"}`)
	other.do("POST", "/api/auth/login", `{"password":"first password"}`)
	want(t, "without the old one", me.do("POST", "/api/auth/password", `{"password":"nope","new":"second password"}`), 403, "Wrong")
	want(t, "from outside", (&visitor{t: t, h: au}).do("POST", "/api/auth/password", `{"password":"first password","new":"second password"}`), 401, "")
	_, _, ended := au.now()
	want(t, "changed", me.do("POST", "/api/auth/password", `{"password":"first password","new":"second password"}`), 200, "ok")
	want(t, "I stay", me.do("GET", "/api/state", ""), 200, "")
	want(t, "the other does not", other.do("GET", "/api/state", ""), 401, "")
	select {
	case <-ended:
	default:
		t.Error("open streams go on")
	}
	// the command in the container, while fwdash runs
	in := filepath.Join(t.TempDir(), "in")
	must(t, os.WriteFile(in, []byte("third password\n"), 0o600))
	f, _ := os.Open(in)
	defer f.Close()
	var out bytes.Buffer
	if c := runPassword(f, &out, d); c != 0 || !strings.Contains(out.String(), "Saved") {
		t.Fatalf("the command: %d %s", c, out.String())
	}
	want(t, "after the command", me.do("GET", "/api/state", ""), 401, "")
	want(t, "the old one", me.do("POST", "/api/auth/login", `{"password":"second password"}`), 403, "")
	want(t, "the new one", me.do("POST", "/api/auth/login", `{"password":"third password"}`), 200, "")
	short, _ := os.Open(os.DevNull)
	if c := runPassword(short, io.Discard, d); c == 0 {
		t.Error("an empty password was taken")
	}
}

// A damaged file must not let the first visitor choose a password.
func TestDamagedPasswordFileKeepsEveryoneOut(t *testing.T) {
	au, d := testAuth(t, false)
	must(t, os.WriteFile(filepath.Join(d, "auth.json"), []byte(`{"hash":`), 0o600))
	v := &visitor{t: t, h: au}
	want(t, "choosing one", v.do("POST", "/api/auth/setup", `{"new":"long enough"}`), 409, "")
	want(t, "signing in", v.do("POST", "/api/auth/login", `{"password":""}`), 403, "")
	must(t, writePassword(filepath.Join(d, "auth.json"), "long enough"))
	want(t, "after the command", v.do("POST", "/api/auth/login", `{"password":"long enough"}`), 200, "")
}

func TestStreamEndsWithTheSession(t *testing.T) {
	au, d := testAuth(t, false)
	gone := make(chan struct{})
	started := make(chan struct{})
	au.next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(started); <-r.Context().Done(); close(gone) })
	v := &visitor{t: t, h: au}
	v.do("POST", "/api/auth/setup", `{"new":"long enough"}`)
	go v.do("GET", "/api/live", "")
	<-started
	must(t, writePassword(filepath.Join(d, "auth.json"), "another one"))
	au.reload()
	select {
	case <-gone:
	case <-time.After(3 * time.Second):
		t.Fatal("the stream goes on")
	}
}

func TestSessionLastsWhileInUse(t *testing.T) {
	au, _ := testAuth(t, false)
	v := &visitor{t: t, h: au}
	v.do("POST", "/api/auth/setup", `{"new":"long enough"}`)
	if c := v.do("GET", "/api/state", "").Header().Get("Set-Cookie"); c != "" {
		t.Errorf("a fresh session is made again: %s", c)
	}
	f, _, _ := au.now()
	cookie := func(left time.Duration) string {
		x := strconv.FormatInt(time.Now().Add(left).Unix(), 10) + ".s.n"
		return x + "." + sign(f.Key, x)
	}
	v.ck["fwdash"] = cookie(time.Hour)
	if w := v.do("GET", "/api/state", ""); w.Code != 200 || w.Header().Get("Set-Cookie") == "" {
		t.Errorf("an old session in use: %d", w.Code)
	}
	v.ck["fwdash"] = cookie(-time.Second)
	want(t, "a session that is over", v.do("GET", "/api/state", ""), 401, "")
}

// Guesses sent all at once must not all be tried before the wait starts.
func TestLockoutHoldsAgainstParallelGuesses(t *testing.T) {
	au, d := testAuth(t, false)
	must(t, writePassword(filepath.Join(d, "auth.json"), "the right one"))
	var tried atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 300 {
		wg.Go(func() {
			<-start
			if au.verify(caller{addr: "192.0.2.1"}, "wrong", "") == errWrongPass {
				tried.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	if n := tried.Load(); n != maxFails {
		t.Fatalf("%d guesses were tried, at most %d allowed", n, maxFails)
	}
	v := &visitor{t: t, h: au, ip: "192.0.2.1"}
	w := v.do("POST", "/api/auth/login", `{"password":"the right one"}`)
	want(t, "while waiting", w, 429, "Too many wrong passwords")
	if w.Header().Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
	v.ip = "192.0.2.2"
	want(t, "from elsewhere", v.do("POST", "/api/auth/login", `{"password":"the right one"}`), 200, "")
}

func TestPasswordOfTheVariablesIsTakenOverOnce(t *testing.T) {
	d := t.TempDir()
	t.Setenv("DATA_DIR", d)
	t.Setenv("WEB_USER", "sam")
	must(t, os.WriteFile(filepath.Join(d, "p"), []byte("hunter2\n"), 0o600))
	t.Setenv("WEB_PASSWORD_FILE", filepath.Join(d, "p"))
	au, err := webAuth(false)
	must(t, err)
	must(t, au.verify(caller{addr: "x"}, "hunter2", ""))
	must(t, writePassword(au.path, "changed later"))
	if au, err = webAuth(false); err != nil || au.verify(caller{addr: "x"}, "hunter2", "") == nil || au.verify(caller{addr: "x"}, "changed later", "") != nil {
		t.Fatalf("the variable won: %v", err)
	}
	must(t, os.Remove(filepath.Join(d, "p"))) // no longer needed
	if _, err = webAuth(false); err != nil {
		t.Fatalf("does not start without the old file: %v", err)
	}
	must(t, os.Remove(au.path))
	if _, err = webAuth(false); err == nil {
		t.Fatal("a login was asked for, but the page opens to the first visitor")
	}
	must(t, os.WriteFile(filepath.Join(d, "p"), []byte("\n"), 0o600))
	if _, err = webAuth(false); err == nil {
		t.Fatal("an empty file opens the page to the first visitor")
	}
	t.Setenv("LOCKOUT_MINUTES", "0")
	if _, err = webAuth(false); err == nil {
		t.Fatal("LOCKOUT_MINUTES=0 accepted")
	}
}

func TestHTTPOnTheSamePortGoesToHTTPS(t *testing.T) {
	t.Setenv("DATA_DIR", t.TempDir())
	cs, err := webTLS()
	must(t, err)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	secure, plain := splitPort(ln)
	g := newGuard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "safe") }), "")
	srv, old := &http.Server{Handler: g, TLSConfig: cs.tlsConfig()}, &http.Server{Handler: g.before(http.HandlerFunc(toHTTPS))}
	go srv.ServeTLS(secure, "", "")
	go old.Serve(plain)
	idle, err := net.Dial("tcp", ln.Addr().String()) // says nothing: must not hold up the others
	must(t, err)
	defer idle.Close()
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := c.Get("https://" + ln.Addr().String() + "/")
	must(t, err)
	if b, _ := io.ReadAll(r.Body); string(b) != "safe" {
		t.Errorf("https: %s", b)
	}
	r.Body.Close()
	ask := func(host string) (int, string) {
		q, _ := http.NewRequest("GET", "http://"+ln.Addr().String()+"/a%20b?x=1", nil)
		q.Host = host
		r, err := c.Do(q)
		must(t, err)
		r.Body.Close()
		return r.StatusCode, r.Header.Get("Location")
	}
	if code, to := ask("192.0.2.4:8084"); code != 307 || to != "https://192.0.2.4:8084/a%20b?x=1" {
		t.Errorf("http: %d %s", code, to)
	}
	if code, to := ask("evil.example.com"); code != 421 || to != "" {
		t.Errorf("an unknown name: %d %s", code, to)
	}
	if _, to := ask("192.0.2.4:x@evil.example.com"); strings.Contains(to, "evil") {
		t.Errorf("sent to another site: %s", to)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	must(t, srv.Shutdown(ctx))
	if _, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second); err == nil {
		t.Error("the port stays open")
	}
}
