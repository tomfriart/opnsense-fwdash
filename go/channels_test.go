package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// inbox is a server that keeps the requests it accepted.
type inbox struct {
	*httptest.Server
	mu    sync.Mutex
	codes []int
	calls int
	got   []string // path, title and priority headers, body
}

func newInbox(t *testing.T, codes ...int) *inbox {
	t.Helper()
	x := &inbox{codes: codes}
	x.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		x.mu.Lock()
		defer x.mu.Unlock()
		code := x.codes[min(x.calls, len(x.codes)-1)]
		x.calls++
		if code < 300 {
			x.got = append(x.got, strings.Join([]string{r.URL.Path, r.Header.Get("Title"), r.Header.Get("Priority"), string(b)}, "|"))
		}
		w.WriteHeader(code)
	}))
	t.Cleanup(x.Close)
	return x
}

func (x *inbox) all() []string {
	x.mu.Lock()
	defer x.mu.Unlock()
	return append([]string(nil), x.got...)
}

func telegramAt(t *testing.T, url string) {
	old := telegramAPI
	telegramAPI = url
	t.Cleanup(func() { telegramAPI = old })
}

func TestEveryChannelGetsTheMessage(t *testing.T) {
	st, now, ctx := testApp(t).st, time.Now(), context.Background()
	teams, ntfy, tg, dc := newTeams(t, 200), newInbox(t, 200), newInbox(t, 200), newInbox(t, 204)
	telegramAt(t, tg.URL)
	n := teamsNotifier(st, teams.URL)
	n.cfg.NtfyURL, n.cfg.TgToken, n.cfg.TgChat, n.cfg.DiscordURL = ntfy.URL+"/topic", "tok", "42", dc.URL
	fireWAN(n)
	if s := shownAs(st); s != sentQueued {
		t.Fatalf("before the delivery, shown as %q", s)
	}
	n.deliverDue(ctx, now)
	if m := teams.messages(); len(m) != 1 {
		t.Errorf("Teams got %q", m)
	}
	if m := ntfy.all(); len(m) != 1 || m[0] != "/topic|WAN problem|high|wan1 is down" {
		t.Errorf("ntfy got %q", m)
	}
	if m := tg.all(); len(m) != 1 || !strings.HasPrefix(m[0], "/bottok/sendMessage|") || !strings.Contains(m[0], `"chat_id":"42"`) || !strings.Contains(m[0], "wan1 is down") {
		t.Errorf("Telegram got %q", m)
	}
	if m := dc.all(); len(m) != 1 || !strings.Contains(m[0], `"title":"WAN problem"`) || !strings.Contains(m[0], `"parse":[]`) {
		t.Errorf("Discord got %q", m)
	}
	if s := shownAs(st); s != "Teams + ntfy + Telegram + Discord" {
		t.Errorf("shown as %q", s)
	}
}

// A channel that is down gets the message later; the others don't get it twice.
func TestEachChannelIsRetriedOnItsOwn(t *testing.T) {
	st, now, ctx := testApp(t).st, time.Now(), context.Background()
	teams, dc := newTeams(t, 503, 200), newInbox(t, 204)
	n := teamsNotifier(st, teams.URL)
	n.cfg.DiscordURL = dc.URL
	fireWAN(n)
	n.deliverDue(ctx, now)
	if s := shownAs(st); s != "Discord (Teams: trying again)" {
		t.Fatalf("with one channel down, shown as %q", s)
	}
	n.deliverDue(ctx, now.Add(10*time.Minute))
	if a, b := len(teams.messages()), len(dc.all()); a != 1 || b != 1 {
		t.Fatalf("Teams got %d, Discord %d", a, b)
	}
	if s := shownAs(st); s != "Teams + Discord" {
		t.Fatalf("at the end, shown as %q", s)
	}
	var left int
	st.db.QueryRow(`SELECT COUNT(*) FROM outbox`).Scan(&left)
	if left != 0 {
		t.Fatalf("%d jobs left", left)
	}
}

func TestChannelThatGivesUpIsNamed(t *testing.T) {
	st, now, ctx := testApp(t).st, time.Now(), context.Background()
	n := teamsNotifier(st, newTeams(t, 503).URL)
	n.cfg.DiscordURL = newInbox(t, 204).URL
	fireWAN(n)
	n.deliverDue(ctx, now)
	n.deliverDue(ctx, now.Add(25*time.Hour))
	if s := shownAs(st); s != "Discord (Teams: not sent)" {
		t.Fatalf("shown as %q", s)
	}
}

// A slow or dead channel must not hold up the others.
func TestChannelsAreSentAtTheSameTime(t *testing.T) {
	st := testApp(t).st
	teams, dc := newTeams(t, 200), newInbox(t, 204)
	teams.delay = 1500 * time.Millisecond
	n := teamsNotifier(st, teams.URL)
	n.cfg.DiscordURL = dc.URL
	fireWAN(n)
	go n.deliverDue(context.Background(), time.Now())
	start := time.Now()
	if !waitFor(func() bool { return len(dc.all()) == 1 }) || time.Since(start) > time.Second {
		t.Fatalf("Discord waited %s", time.Since(start))
	}
	waitFor(func() bool { return len(teams.messages()) == 1 })
}

// ntfy servers are the only free address in the settings: a redirect must not lead elsewhere.
func TestNtfyRedirectIsNotFollowed(t *testing.T) {
	inside := newInbox(t, 200)
	hop := httptest.NewServer(http.RedirectHandler(inside.URL+"/secret", http.StatusTemporaryRedirect))
	defer hop.Close()
	if err := sendNtfy(context.Background(), NotifySettings{NtfyURL: hop.URL + "/topic"}, "t", "b", false); err == nil {
		t.Error("a redirect counts as delivered")
	}
	if len(inside.all()) != 0 {
		t.Error("the redirect was followed")
	}
}

func TestAddressesAndTokensAreNotLogged(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(io.Discard)
	telegramAt(t, "http://127.0.0.1:1")
	st := testApp(t).st
	n := teamsNotifier(st, "http://127.0.0.1:1/teamsSECRET")
	n.cfg.NtfyURL, n.cfg.TgToken, n.cfg.TgChat, n.cfg.DiscordURL = "http://127.0.0.1:1/ntfySECRET", "tgSECRET", "42", "http://127.0.0.1:1/discordSECRET"
	fireWAN(n)
	n.deliverDue(context.Background(), time.Now())
	if s := buf.String(); strings.Contains(s, "SECRET") || strings.Count(s, "request failed") != 4 {
		t.Fatalf("log: %s", s)
	}
}

func TestChannelSecretsStayOnTheServer(t *testing.T) {
	a := testApp(t)
	full := NotifySettings{TeamsURL: "https://teams.example/hook?sig=SECRET", NtfyURL: "https://ntfy.example/SECRET", TgToken: "SECRET", TgChat: "42",
		DiscordURL: "https://discord.com/api/webhooks/SECRET", QuietOff: true}
	if err := a.notif.Save(full); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	a.handleNotify(w, httptest.NewRequest("GET", "/api/notify", nil))
	if strings.Contains(w.Body.String(), "SECRET") {
		t.Fatalf("sent to the browser: %s", w.Body)
	}
	var got struct{ Settings NotifySettings }
	json.Unmarshal(w.Body.Bytes(), &got)
	got.Settings.TgChat = "43" // the page saves what it was given, with one change
	b, _ := json.Marshal(got.Settings)
	w = httptest.NewRecorder()
	a.handleNotify(w, httptest.NewRequest("POST", "/api/notify", bytes.NewReader(b)))
	c := a.notif.Settings()
	if w.Code != 200 || c.TgChat != "43" || c.TeamsURL != full.TeamsURL || c.NtfyURL != full.NtfyURL || c.TgToken != full.TgToken || c.DiscordURL != full.DiscordURL {
		t.Fatalf("%d %s: %+v", w.Code, w.Body, c)
	}
}

// Settings saved by the first fwdash for OPNsense keep working.
func TestSettingsOfTheFirstVersionAreKept(t *testing.T) {
	st := testApp(t).st
	st.SetSetting("notify", `{"ntfyUrl":"https://ntfy.sh/abc","tgToken":"tok","tgChat":"42","discordUrl":"https://discord.com/api/webhooks/1/x","loginMode":"all","wgMinutes":45,"rules":{"wg_offline":true,"gone_rule":true}}`)
	c := NewNotifier(st, NewHub()).Settings()
	if c.NtfyURL != "https://ntfy.sh/abc" || c.TgToken != "tok" || c.TgChat != "42" || c.DiscordURL == "" || c.LoginMode != "all" || c.WgMinutes != 45 {
		t.Fatalf("%+v", c)
	}
	if !c.Rules["wg_offline"] || !c.Rules["threat_high"] || c.Rules["gone_rule"] {
		t.Fatalf("rules %v", c.Rules)
	}
}

func TestValidNtfy(t *testing.T) {
	for s, want := range map[string]bool{
		"https://ntfy.sh/my-topic_1":         true,
		"http://192.168.1.20:8080/alerts":    true,
		"https://user:pw@ntfy.example/topic": true,
		"https://ntfy.sh/":                   false,
		"https://ntfy.sh/a/b":                false,
		"https://ntfy.sh/topic?x=1":          false,
		"http://127.0.0.1:8080/api":          false,
		"http://localhost/topic":             false,
		"http://169.254.169.254/latest":      false,
		"ftp://ntfy.sh/topic":                false,
		"http://[::1]/topic":                 false,
	} {
		if validNtfy(s) != want {
			t.Errorf("validNtfy(%q) = %v, want %v", s, !want, want)
		}
	}
}

// An ntfy server with access control takes a message only with an access token.
func TestNtfyToken(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get("Authorization"))
		if r.Header.Get("Authorization") != "Bearer tk_SECRET" {
			w.WriteHeader(403)
		}
	}))
	defer srv.Close()
	cfg := NotifySettings{NtfyURL: srv.URL + "/topic"}
	if err := sendNtfy(context.Background(), cfg, "t", "b", false); err == nil || got[0] != "" {
		t.Errorf("without a token: %v, sent %q", err, got)
	}
	cfg.NtfyToken = "tk_SECRET"
	if err := sendNtfy(context.Background(), cfg, "t", "b", false); err != nil {
		t.Errorf("with the token: %v, sent %q", err, got)
	}
	// the token goes before a name and password in the address
	cfg.NtfyURL = strings.Replace(srv.URL, "http://", "http://user:pw@", 1) + "/topic"
	if err := sendNtfy(context.Background(), cfg, "t", "b", false); err != nil {
		t.Errorf("with a token and a password: %v, sent %q", err, got)
	}
}

func TestNtfyTokenIsKeptSafe(t *testing.T) {
	a := testApp(t)
	save := func(url, token string) (int, string) {
		b, _ := json.Marshal(NotifySettings{NtfyURL: url, NtfyToken: token, QuietOff: true})
		w := httptest.NewRecorder()
		a.handleNotify(w, httptest.NewRequest("POST", "/api/notify", bytes.NewReader(b)))
		return w.Code, w.Body.String()
	}
	const home = "https://ntfy.example/topic"
	if code, s := save(home, " tk_SECRET "); code != 200 || a.notif.Settings().NtfyToken != "tk_SECRET" {
		t.Fatalf("saving: %d %s, kept %q", code, s, a.notif.Settings().NtfyToken)
	}
	w := httptest.NewRecorder()
	a.handleNotify(w, httptest.NewRequest("GET", "/api/notify", nil))
	if strings.Contains(w.Body.String(), "SECRET") || !strings.Contains(w.Body.String(), `"ntfyToken":"`+hiddenSecret) {
		t.Fatalf("sent to the browser: %s", w.Body)
	}
	for _, url := range []string{hiddenSecret, home, "https://ntfy.example/other"} { // the same server
		if code, s := save(url, hiddenSecret); code != 200 || a.notif.Settings().NtfyToken != "tk_SECRET" {
			t.Errorf("%s: %d %s, kept %q", url, code, s, a.notif.Settings().NtfyToken)
		}
	}
	// anyone who opens the page can change the address: the saved token must not go to another server
	for _, url := range []string{"https://evil.example/topic", "http://ntfy.example/topic", "https://ntfy.example:8443/topic"} {
		if code, s := save(url, hiddenSecret); code != 400 || !strings.Contains(s, "token") || a.notif.Settings().NtfyURL != "https://ntfy.example/other" {
			t.Errorf("%s: %d %s, now %q", url, code, s, a.notif.Settings().NtfyURL)
		}
	}
	for _, bad := range []string{"password", "Bearer tk_abc", "tk_a\r\nX-Other: 1"} {
		if code, _ := save(home, bad); code != 400 {
			t.Errorf("token %q is taken", bad)
		}
	}
	if code, _ := save("https://other.example/topic", "tk_new"); code != 200 || a.notif.Settings().NtfyToken != "tk_new" {
		t.Error("another server with its own token is refused")
	}
	if code, _ := save("", hiddenSecret); code != 200 || a.notif.Settings().NtfyToken != "" {
		t.Error("the token stays after the address is cleared")
	}
}
