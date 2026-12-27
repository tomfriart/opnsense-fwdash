package main

// The password of fwdash: it opens the page, and applying changes on OPNsense asks for
// it again (changes.go). It is kept as a slow hash in DATA_DIR/auth.json, together with
// the key that signs the sessions. "fwdash password", run inside the container, writes
// the same file; a running fwdash notices that and signs every device out.

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	passLeast   = 8
	passMost    = 200
	maxFails    = 5                   // wrong passwords before an address has to wait
	sessionLife = 12 * time.Hour      // since it was last used
	stayLife    = 90 * 24 * time.Hour // with "Stay signed in"
)

var hashRounds = 600_000 // OWASP: at least this many for PBKDF2 with SHA-256

var (
	errWrongPass = errors.New("Wrong password") //nolint:staticcheck // shown as it is
	errPassSet   = errors.New("There is a password already: sign in with it")
)

type authFile struct {
	Hash string `json:"hash"` // pbkdf2-sha256$rounds$salt$hash
	Key  []byte `json:"key"`  // signs the sessions; a new password makes a new one
}

type auth struct {
	next    http.Handler
	path    string // of auth.json
	page    string // of login.html
	https   bool
	lockout time.Duration // 0 = never

	mu    sync.Mutex
	f     authFile // empty Hash: no password yet
	bad   bool     // the file is there but cannot be used: nobody gets in
	seen  os.FileInfo
	ended chan struct{} // closed when the sessions end

	tryMu sync.Mutex // one check at a time: guesses cannot keep the processor busy
	fails map[string]*failState
	wrong map[string]*wrongCount // for the notification; it remembers longer than fails

	proxy func(ip string) bool                   // a proxy of yours, that names the real sender
	warn  func(from caller, n int, doing string) // n wrong passwords
}

// wrongCount counts the wrong passwords of one address, until a right one or a quiet hour.
type wrongCount struct {
	n    int
	last time.Time
}

type failState struct {
	n     int
	until time.Time // has to wait until
	last  time.Time
}

func newAuth(dataDir, staticDir string, https bool, lockout time.Duration) *auth {
	au := &auth{path: filepath.Join(dataDir, "auth.json"), page: filepath.Join(staticDir, "login.html"), https: https, lockout: lockout,
		ended: make(chan struct{}), fails: map[string]*failState{}, wrong: map[string]*wrongCount{}}
	au.reload()
	return au
}

// ---------- the file ----------

func hashPassword(pw string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	k, err := pbkdf2.Key(sha256.New, pw, salt, hashRounds, 32)
	if err != nil {
		return "", err
	}
	b := base64.RawStdEncoding
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", hashRounds, b.EncodeToString(salt), b.EncodeToString(k)), nil
}

func checkPassword(hash, pw string) bool {
	p := strings.Split(hash, "$")
	if len(p) != 4 || p[0] != "pbkdf2-sha256" {
		return false
	}
	rounds, err := strconv.Atoi(p[1])
	salt, e2 := base64.RawStdEncoding.DecodeString(p[2])
	want, e3 := base64.RawStdEncoding.DecodeString(p[3])
	if err != nil || e2 != nil || e3 != nil || rounds < 1 || rounds > 10_000_000 || len(want) != 32 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, rounds, 32)
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

func goodPassword(pw string) error {
	switch n := utf8.RuneCountInString(pw); {
	case n < passLeast:
		return fmt.Errorf("Use at least %d characters", passLeast) //nolint:staticcheck
	case n > passMost:
		return fmt.Errorf("Use at most %d characters", passMost) //nolint:staticcheck
	}
	return nil
}

// writePassword replaces the file in one go, so it is never half written.
func writePassword(path, pw string) error {
	hash, err := hashPassword(pw)
	if err != nil {
		return err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	b, _ := json.Marshal(authFile{hash, key})
	return writePrivate(path, b)
}

// writePrivate writes a file that only fwdash may read. Run as root ("docker exec -u root")
// it still belongs to the owner of the folder.
func writePrivate(path string, b []byte) error {
	t, err := os.CreateTemp(filepath.Dir(path), ".new-*") // made with mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(t.Name())
	_, err = t.Write(b)
	if err == nil {
		err = t.Sync()
	}
	if cerr := t.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if st, err := os.Stat(filepath.Dir(path)); err == nil && os.Geteuid() == 0 {
		if s, ok := st.Sys().(*syscall.Stat_t); ok {
			os.Chown(t.Name(), int(s.Uid), int(s.Gid))
		}
	}
	return os.Rename(t.Name(), path)
}

// reload takes the file over when it changed.
func (au *auth) reload() {
	au.mu.Lock()
	defer au.mu.Unlock()
	st, err := os.Stat(au.path)
	if err == nil && au.seen != nil && os.SameFile(st, au.seen) && st.ModTime().Equal(au.seen.ModTime()) && st.Size() == au.seen.Size() {
		return
	}
	var f authFile
	bad := false
	switch {
	case errors.Is(err, os.ErrNotExist):
		st = nil
	case err != nil:
		bad = true
	default:
		b, rerr := os.ReadFile(au.path)
		if rerr != nil || json.Unmarshal(b, &f) != nil || f.Hash == "" || len(f.Key) < 32 {
			f, bad = authFile{}, true
		}
	}
	if bad && !au.bad {
		log.Printf("web: %s cannot be used, so nobody can sign in. Run: docker exec -it fwdash /fwdash password", au.path)
	}
	if string(f.Key) != string(au.f.Key) || bad != au.bad {
		close(au.ended)
		au.ended = make(chan struct{})
	}
	au.f, au.bad, au.seen = f, bad, st
}

func (au *auth) now() (f authFile, set bool, ended chan struct{}) {
	au.reload()
	au.mu.Lock()
	defer au.mu.Unlock()
	return au.f, au.bad || au.f.Hash != "", au.ended
}

// watch notices a password that was changed from outside, also when nobody asks for anything.
func (au *auth) watch(ctx context.Context) {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			au.reload()
		}
	}
}

// takeOver keeps using the password that was in the variables of the container, once.
func (au *auth) takeOver(pw string) error {
	_, set, _ := au.now()
	if pw == "" {
		return nil
	}
	if !set {
		if err := writePassword(au.path, pw); err != nil {
			return err
		}
		log.Printf("web: took over the password of WEB_PASSWORD")
		au.reload()
	}
	log.Printf("web: WEB_USER and WEB_PASSWORD are no longer used: you can remove them")
	return nil
}

// ---------- checking it ----------

// caller is who sent a request.
type caller struct {
	addr string
	via  string // the proxy that says so
}

func (c caller) String() string {
	if c.via != "" {
		return c.addr + " (through " + c.via + ")"
	}
	return c.addr
}

// key is what its wrong passwords are counted by: whoever has one IPv6 address has a whole network of them.
func (c caller) key() string {
	k := c.addr
	if ip := net.ParseIP(k); ip != nil && ip.To4() == nil {
		k = ip.Mask(net.CIDRMask(64, 128)).String()
	}
	return strings.TrimSpace(k + " " + c.via)
}

// from looks behind your own proxy: it adds the address of the sender at the end of
// X-Forwarded-For. What stands before it can be made up by the sender.
func (au *auth) from(r *http.Request) caller {
	h := hostOnly(r.RemoteAddr)
	if l := r.Header.Values("X-Forwarded-For"); len(l) > 0 && au.proxy != nil && au.proxy(h) {
		p := strings.Split(l[len(l)-1], ",")
		if ip := net.ParseIP(strings.TrimSpace(p[len(p)-1])); ip != nil {
			return caller{ip.String(), h}
		}
	}
	return caller{addr: h}
}

type errWait time.Duration

func (e errWait) Error() string {
	m := int(time.Duration(e).Minutes() + 0.99)
	if m <= 1 {
		return "Too many wrong passwords. Try again in a minute"
	}
	return fmt.Sprintf("Too many wrong passwords. Try again in %d minutes", m)
}

// verify checks the password and counts the wrong ones per address. doing: what it is asked for.
func (au *auth) verify(c caller, pw, doing string) error {
	n, err := au.check(c, pw)
	if n > 0 && n%maxFails == 0 && au.warn != nil {
		au.warn(c, n, doing)
	}
	return err
}

func (au *auth) check(c caller, pw string) (wrong int, err error) {
	au.tryMu.Lock()
	defer au.tryMu.Unlock()
	// A proxy as a whole may try more often than one address, but not without end: the
	// address it names could be made up, when it is not really a proxy.
	limits := map[string]int{c.key(): maxFails}
	if c.via != "" {
		limits["all through "+c.via] = 4 * maxFails
	}
	for k := range limits {
		if fs := au.fails[k]; fs != nil && au.lockout > 0 {
			if left := time.Until(fs.until); left > 0 {
				return 0, errWait(left)
			}
		}
	}
	f, _, _ := au.now()
	if len(pw) <= 4*passMost && f.Hash != "" && checkPassword(f.Hash, pw) {
		delete(au.fails, c.key())
		delete(au.wrong, c.key())
		return 0, nil
	}
	if len(au.fails) > 10000 {
		au.fails = map[string]*failState{}
	}
	for k, most := range limits {
		fs := au.fails[k]
		if fs == nil || time.Since(fs.last) > max(au.lockout, time.Minute) {
			fs = &failState{}
			au.fails[k] = fs
		}
		fs.n++
		fs.last = time.Now()
		if au.lockout > 0 && fs.n >= most {
			fs.n, fs.until = 0, time.Now().Add(au.lockout)
			log.Printf("web: %s has to wait %s after %d wrong passwords", k, au.lockout, most)
		}
	}
	if len(au.wrong) > 10000 {
		au.wrong = map[string]*wrongCount{}
	}
	w := au.wrong[c.key()]
	if w == nil || time.Since(w.last) > time.Hour {
		w = &wrongCount{}
		au.wrong[c.key()] = w
	}
	w.n++
	w.last = time.Now()
	return w.n, errWrongPass
}

// named is an address with the name of its device.
func (a *App) named(addr string) string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if n := a.nameOf(addr); n != "" {
		return n + " (" + addr + ")"
	}
	return addr
}

// watchSignIns tells the sign-in which proxies to believe, and tells you about wrong passwords.
func (a *App) watchSignIns(au *auth) {
	au.proxy = func(ip string) bool {
		p := net.ParseIP(ip)
		a.mu.RLock()
		own := a.fwIPs[ip] // the proxy on OPNsense itself (HAProxy, Caddy, nginx)
		a.mu.RUnlock()
		return own || p != nil && slices.ContainsFunc(a.proxies, func(n *net.IPNet) bool { return n.Contains(p) })
	}
	au.warn = func(c caller, n int, doing string) {
		body := fmt.Sprintf("%d wrong passwords in a row from %s, the last one for %s.", n, a.named(c.addr), doing)
		if au.lockout > 0 {
			body += fmt.Sprintf(" After every %d it has to wait %s.", maxFails, waitText(au.lockout))
		}
		key := c.via // whoever makes up addresses does not get a message for each of them
		if key == "" {
			key = c.key()
		}
		a.notif.Fire("fwdash_login", "fwlogin:"+key, "Wrong passwords for fwdash", body, true)
	}
}

func waitText(d time.Duration) string {
	if m := int(d.Minutes() + 0.5); m > 1 {
		return fmt.Sprintf("%d minutes", m)
	}
	return "a minute"
}

func passErr(w http.ResponseWriter, err error) {
	var wait errWait
	if errors.As(err, &wait) {
		w.Header().Set("Retry-After", strconv.Itoa(int(time.Duration(wait).Seconds())+1))
		jsonErr(w, http.StatusTooManyRequests, err.Error())
		return
	}
	jsonErr(w, http.StatusForbidden, err.Error()) // not 401: that means signed out
}

// ---------- sessions: a signed cookie ----------

func (au *auth) cookieName() string {
	if au.https {
		return "__Host-fwdash"
	}
	return "fwdash"
}

func sign(key []byte, v string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(v))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// signIn takes the key that was read when the password or the old session was checked: one that
// was right for the old password must not become a session of the new one.
func (au *auth) signIn(w http.ResponseWriter, key []byte, stay bool) {
	n := make([]byte, 12)
	rand.Read(n)
	life, kind := sessionLife, "s"
	if stay {
		life, kind = stayLife, "l"
	}
	v := fmt.Sprintf("%d.%s.%s", time.Now().Add(life).Unix(), kind, base64.RawURLEncoding.EncodeToString(n))
	c := &http.Cookie{Name: au.cookieName(), Value: v + "." + sign(key, v), Path: "/", HttpOnly: true, Secure: au.https, SameSite: http.SameSiteLaxMode}
	if stay {
		c.MaxAge = int(life.Seconds())
	}
	http.SetCookie(w, c)
}

// session says whether the request is signed in, and until when.
func (au *auth) session(r *http.Request, key []byte) (ok, stay bool, left time.Duration) {
	c, err := r.Cookie(au.cookieName())
	if err != nil || len(key) == 0 {
		return
	}
	i := strings.LastIndexByte(c.Value, '.')
	if i < 0 || !hmac.Equal([]byte(sign(key, c.Value[:i])), []byte(c.Value[i+1:])) {
		return
	}
	p := strings.Split(c.Value[:i], ".")
	exp, err := strconv.ParseInt(p[0], 10, 64)
	if err != nil || len(p) != 3 {
		return
	}
	left = time.Until(time.Unix(exp, 0))
	return left > 0, p[1] == "l", left
}

// ---------- in front of everything ----------

// open lists what the sign-in page needs itself.
func open(p string) bool {
	switch p {
	case "/app.css", "/js/theme.js", "/js/login.js", "/manifest.json", "/sw.js", "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png", "/favicon.ico":
		return true
	}
	rest, ok := strings.CutPrefix(p, "/icons/")
	return ok && !strings.ContainsAny(rest, "/\\") && !strings.Contains(rest, "..")
}

func (au *auth) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if p == "/api/health" {
		if ip := net.ParseIP(hostOnly(r.RemoteAddr)); ip != nil && ip.IsLoopback() { // the container's own check
			au.next.ServeHTTP(w, r)
			return
		}
	}
	if isAct(r) { // a button in a notification has its own key (acts.go)
		au.next.ServeHTTP(w, r)
		return
	}
	if strings.HasPrefix(p, "/api/auth/") {
		au.api(w, r)
		return
	}
	if open(p) && r.URL.RawPath == "" {
		au.next.ServeHTTP(w, r)
		return
	}
	f, _, ended := au.now()
	ok, stay, left := au.session(r, f.Key)
	if !ok {
		if strings.HasPrefix(p, "/api/") {
			jsonErr(w, http.StatusUnauthorized, "Sign in again")
			return
		}
		au.signInPage(w, r)
		return
	}
	if life := map[bool]time.Duration{true: stayLife, false: sessionLife}[stay]; left < life*3/4 && p != "/api/live" {
		au.signIn(w, f.Key, stay) // in use: it lasts longer
	}
	if p == "/api/live" { // a stream that is open ends with the sessions
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		go func() {
			select {
			case <-ended:
				cancel()
			case <-ctx.Done():
			}
		}()
		r = r.WithContext(ctx)
	}
	au.next.ServeHTTP(w, r)
}

// signInPage answers with 401, so the service worker does not keep it as the page itself.
func (au *auth) signInPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		jsonErr(w, http.StatusUnauthorized, "Sign in again")
		return
	}
	b, err := os.ReadFile(au.page)
	if err != nil {
		http.Error(w, "fwdash: the sign-in page is missing (login.html)", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	w.Write(b)
}

func (au *auth) api(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	what := strings.TrimPrefix(r.URL.Path, "/api/auth/")
	f, set, _ := au.now()
	if what == "state" {
		writeJSON(w, map[string]bool{"set": set})
		return
	}
	if r.Method != http.MethodPost {
		jsonErr(w, 405, "POST only")
		return
	}
	var q struct {
		Password string `json:"password"`
		New      string `json:"new"`
		Stay     bool   `json:"stay"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&q); err != nil {
		jsonErr(w, 400, "bad request")
		return
	}
	client := au.from(r)
	switch what {
	case "login":
		if !set {
			jsonErr(w, http.StatusConflict, "There is no password yet: reload this page")
			return
		}
		if err := au.verify(client, q.Password, "signing in"); err != nil {
			passErr(w, err)
			return
		}
		au.signIn(w, f.Key, q.Stay)
	case "setup": // the first password; whoever has one signs in instead
		if err := goodPassword(q.New); err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
		au.tryMu.Lock()
		if _, set, _ := au.now(); set {
			au.tryMu.Unlock()
			jsonErr(w, http.StatusConflict, errPassSet.Error())
			return
		}
		err := writePassword(au.path, q.New)
		au.tryMu.Unlock()
		if err != nil {
			jsonErr(w, 500, "The password could not be saved: "+err.Error())
			return
		}
		log.Printf("web: %s chose the password", client)
		f, _, _ = au.now()
		au.signIn(w, f.Key, q.Stay)
	case "logout":
		http.SetCookie(w, &http.Cookie{Name: au.cookieName(), Path: "/", MaxAge: -1, HttpOnly: true, Secure: au.https, SameSite: http.SameSiteLaxMode})
	case "password":
		ok, stay, _ := au.session(r, f.Key)
		if !ok {
			jsonErr(w, http.StatusUnauthorized, "Sign in again")
			return
		}
		if err := goodPassword(q.New); err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
		if err := au.verify(client, q.Password, "changing the password"); err != nil {
			passErr(w, err)
			return
		}
		if err := writePassword(au.path, q.New); err != nil {
			jsonErr(w, 500, "The password could not be saved: "+err.Error())
			return
		}
		log.Printf("web: %s changed the password", client)
		f, _, _ = au.now()
		au.signIn(w, f.Key, stay) // the other devices are signed out
	default:
		jsonErr(w, 404, "not found")
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// ---------- docker exec -it fwdash /fwdash password ----------

func runPassword(in *os.File, out io.Writer, dataDir string) int {
	fail := func(err error) int { fmt.Fprintln(out, err); return 1 }
	if st, err := os.Stat(dataDir); err != nil || !st.IsDir() {
		return fail(fmt.Errorf("the data folder %s is missing", dataDir))
	}
	var pw string
	if isTerminal(in) {
		fmt.Fprintf(out, "New password for fwdash, at least %d characters: ", passLeast)
		a, err := readHidden(in)
		fmt.Fprintln(out)
		if err != nil {
			return fail(err)
		}
		if err := goodPassword(a); err != nil {
			return fail(err)
		}
		fmt.Fprint(out, "Once more: ")
		b, err := readHidden(in)
		fmt.Fprintln(out)
		if err != nil {
			return fail(err)
		}
		if a != b {
			return fail(errors.New("The two are not the same. Nothing was changed")) //nolint:staticcheck
		}
		pw = a
	} else { // echo … | docker exec -i fwdash /fwdash password
		line, err := bufio.NewReader(in).ReadString('\n')
		if err != nil && err != io.EOF {
			return fail(err)
		}
		pw = strings.TrimRight(line, "\r\n")
		if pw == "" {
			return fail(errors.New("Run it with: docker exec -it fwdash /fwdash password")) //nolint:staticcheck
		}
		if err := goodPassword(pw); err != nil {
			return fail(err)
		}
	}
	if err := writePassword(filepath.Join(dataDir, "auth.json"), pw); err != nil {
		return fail(fmt.Errorf("not saved: %w", err))
	}
	fmt.Fprintln(out, "Saved. Every device has to sign in again.")
	return 0
}
