package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

type changesView struct {
	List []Change   `json:"list"`
	Run  *changeRun `json:"run"`
}

// changesApp is signed in at a fake OPNsense, with a password.
func changesApp(t *testing.T) (*App, *fakeSense, *visitor) {
	a, f := heldApp(t)
	f.aliases[blocklistAlias] = ""
	f.aliases["geo_allowed"] = "BE\nES"
	a.auth = newAuth(t.TempDir(), "", false, time.Minute)
	must(t, writePassword(a.auth.path, "long enough"))
	a.auth.next = a.Routes(http.NotFoundHandler())
	v := &visitor{t: t, h: newGuard(a.auth, "example.com")}
	want(t, "sign in", v.do("POST", "/api/auth/login", `{"password":"long enough"}`), 200, "")
	f.calls = nil
	return a, f, v
}

func add(t *testing.T, v *visitor, path string, body any) changesView {
	t.Helper()
	b, _ := json.Marshal(body)
	w := v.do("POST", "/api/changes", fmt.Sprintf(`{"add":[{"path":%q,"body":%s}]}`, path, b))
	want(t, "adding "+path, w, 200, "")
	var c changesView
	json.Unmarshal(w.Body.Bytes(), &c)
	return c
}

func applyBody(a *App) string {
	ids := []string{}
	for _, c := range a.changes.list {
		ids = append(ids, c.ID)
	}
	b, _ := json.Marshal(map[string]any{"password": "long enough", "ids": ids})
	return string(b)
}

func applyAll(t *testing.T, a *App, v *visitor) changesView {
	t.Helper()
	want(t, "applying", v.do("POST", "/api/changes/apply", applyBody(a)), 200, `"on":true`)
	a.changes.wg.Wait()
	var c changesView
	json.Unmarshal(v.do("GET", "/api/changes", "").Body.Bytes(), &c)
	return c
}

func (f *fakeSense) posts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(f.calls), func(c string) bool {
		return !strings.HasPrefix(c, "POST /api/firewall/") && !strings.Contains(c, "kill_states")
	})
}

func TestManyChangesAreAppliedOnce(t *testing.T) {
	a, f, v := changesApp(t)
	add(t, v, "/api/block", map[string]any{"ip": "198.51.100.66"})
	add(t, v, "/api/block", map[string]any{"ip": "198.51.100.67"})
	add(t, v, "/api/pause", map[string]any{"ip": "192.168.1.10", "minutes": 60})
	c := add(t, v, "/api/block", map[string]any{"ip": "198.51.100.66"})
	if len(c.List) != 3 || c.List[2].ID == c.List[0].ID {
		t.Fatalf("the same change twice: %+v", c.List)
	}
	if n := len(f.posts()); n != 0 {
		t.Fatalf("something was sent before applying: %v", f.posts())
	}
	want(t, "without the password", v.do("POST", "/api/changes/apply", `{}`), 403, "Wrong password")
	if n := len(f.posts()); n != 0 {
		t.Fatalf("something was sent without the password: %v", f.posts())
	}
	c = applyAll(t, a, v)
	if len(c.List) != 0 || c.Run == nil || c.Run.On || c.Run.Apply != "ok" {
		t.Fatalf("after applying: %+v %+v", c.List, c.Run)
	}
	for _, s := range c.Run.Steps {
		if s.State != "ok" {
			t.Errorf("%s: %s %s", s.Path, s.State, s.Error)
		}
	}
	p, apply, kill := f.posts(), "POST /api/firewall/alias/reconfigure", "POST /api/diagnostics/firewall/kill_states"
	n := 0
	for _, x := range p {
		if x == apply {
			n++
		}
	}
	if n != 1 || slices.Index(p, kill) < slices.Index(p, apply) || slices.Index(p, kill) != len(p)-1 {
		t.Errorf("one apply, then closing the connections: %v", p)
	}
	if got := f.list(blocklistAlias); got != "198.51.100.66\n198.51.100.67" {
		t.Errorf("blocked: %q", got)
	}
	if left := time.Until(time.UnixMilli(a.more.Paused["192.168.1.10"])); left < 59*time.Minute {
		t.Errorf("the hour counts from applying: %v", left)
	}
}

func TestNothingGetsPastTheList(t *testing.T) {
	a, f, v := changesApp(t)
	for p := range a.changes.do {
		want(t, p, v.do("POST", p, `{"ip":"198.51.100.66"}`), 403, "list")
	}
	if len(f.posts()) != 0 {
		t.Errorf("sent: %v", f.posts())
	}
	want(t, "reading goes on", v.do("GET", "/api/quarantine", ""), 200, "nets")
	want(t, "something else on the list", v.do("POST", "/api/changes", `{"add":[{"path":"/api/auth/password","body":{}}]}`), 400, "cannot")
	want(t, "no object", v.do("POST", "/api/changes", `{"add":[{"path":"/api/block","body":[1]}]}`), 400, "cannot")
	want(t, "an empty list", v.do("POST", "/api/changes/apply", `{"password":"long enough"}`), 409, "nothing")
	out := &visitor{t: t, h: v.h, ip: "192.0.2.77"}
	want(t, "not signed in", out.do("POST", "/api/changes", `{"add":[{"path":"/api/block","body":{"ip":"198.51.100.1"}}]}`), 401, "")
	want(t, "not signed in, with the password", out.do("POST", "/api/changes/apply", `{"password":"long enough"}`), 401, "")
}

func TestOneFailsTheOthersGoOn(t *testing.T) {
	a, f, v := changesApp(t)
	add(t, v, "/api/block", map[string]any{"ip": "192.168.1.77"}) // refused: a local address
	add(t, v, "/api/block", map[string]any{"ip": "198.51.100.66"})
	c := applyAll(t, a, v)
	if len(c.List) != 1 || !strings.Contains(c.List[0].Error, "private") || c.Run.Steps[0].State != "bad" || c.Run.Steps[1].State != "ok" {
		t.Fatalf("%+v %+v", c.List, c.Run)
	}
	if f.list(blocklistAlias) != "198.51.100.66" {
		t.Errorf("blocked: %q", f.list(blocklistAlias))
	}
	b := &App{st: a.st} // the list is there after a restart
	b.loadChanges()
	if len(b.changes.list) != 1 || b.changes.list[0].Error == "" {
		t.Errorf("after a restart: %+v", b.changes.list)
	}
	want(t, "take it out", v.do("POST", "/api/changes", `{"remove":["`+c.List[0].ID+`"]}`), 200, `"list":[]`)
}

// OPNsense saves, but applying fails: nothing may be called done, and the next time has to apply it.
func TestSavedButNotApplied(t *testing.T) {
	defer func(d time.Duration) { applyAgain = d }(applyAgain)
	applyAgain = time.Millisecond
	a, f, v := changesApp(t)
	f.failApply = true
	add(t, v, "/api/block", map[string]any{"ip": "198.51.100.66"})
	add(t, v, "/api/pause", map[string]any{"ip": "192.168.1.10"})
	c := applyAll(t, a, v)
	if len(c.List) != 2 || !strings.Contains(c.List[0].Error, "not in use yet") || c.Run.Apply != "bad" || len(f.killed) != 0 {
		t.Fatalf("%+v %+v killed %v", c.List, c.Run, f.killed)
	}
	f.failApply = false
	f.calls = nil
	c = applyAll(t, a, v)
	if len(c.List) != 0 || !slices.Contains(f.posts(), "POST /api/firewall/filter/apply") || a.st.Setting("changesOwed") != "" {
		t.Fatalf("again: %+v %v", c.List, f.posts())
	}
}

func TestWhileApplyingTheRestIsFree(t *testing.T) {
	a, f, v := changesApp(t)
	c := add(t, v, "/api/block", map[string]any{"ip": "198.51.100.66"})
	first := c.List[0].ID
	in, on := make(chan struct{}), make(chan struct{})
	f.onSave = func() { close(in); <-on }
	want(t, "applying", v.do("POST", "/api/changes/apply", applyBody(a)), 200, "")
	<-in
	want(t, "twice", v.do("POST", "/api/changes/apply", `{"password":"long enough"}`), 409, "already")
	want(t, "taking it out now", v.do("POST", "/api/changes", `{"remove":["`+first+`"]}`), 409, "being applied")
	want(t, "discarding now", v.do("POST", "/api/changes", `{"clear":true}`), 409, "being applied")
	add(t, v, "/api/pause", map[string]any{"ip": "192.168.1.10"})
	close(on)
	a.changes.wg.Wait()
	if l := a.changes.list; len(l) != 1 || l[0].Path != "/api/pause" {
		t.Errorf("what was added meanwhile: %+v", l)
	}
}

func TestBatchOrder(t *testing.T) {
	b := &opnBatch{}
	ctx := context.WithValue(context.Background(), batchKey{}, b)
	f := newFakeSense()
	a := featureApp(t, f)
	al, fi := "/api/firewall/alias/reconfigure", "/api/firewall/filter/apply"
	b.next()
	must(t, a.opn.Post(ctx, al, nil, nil))
	must(t, a.opn.Post(ctx, fi, nil, nil))
	b.next()
	must(t, a.opn.Post(ctx, al, nil, nil)) // another change: goes along with the first
	if b.again || len(f.posts()) != 0 {
		t.Fatalf("%+v %v", b, f.posts())
	}
	b.next()
	must(t, a.opn.Post(ctx, fi, nil, nil))
	must(t, a.opn.Post(ctx, al, nil, nil)) // its aliases go once no rule uses them
	must(t, a.applyBatch(context.Background(), b))
	if got := f.posts(); !slices.Equal(got, []string{"POST " + al, "POST " + fi, "POST " + al}) {
		t.Errorf("%v", got)
	}
}

// What was saved but not applied is tried again by itself, also after fwdash was stopped half-way.
func TestFailedApplyIsTriedAgain(t *testing.T) {
	defer func(d, l time.Duration) { applyAgain, applyLater = d, l }(applyAgain, applyLater)
	applyAgain, applyLater = time.Millisecond, 20*time.Millisecond
	a, f, v := changesApp(t)
	f.failApply = true
	add(t, v, "/api/pause", map[string]any{"ip": "192.168.1.10"})
	if c := applyAll(t, a, v); len(c.List) != 1 || !c.List[0].Saved {
		t.Fatalf("%+v", c.List)
	}
	f.mu.Lock()
	f.failApply, f.killed = false, nil
	f.mu.Unlock()
	if !waitFor(func() bool {
		n := a.changesNow()
		return len(n["list"].([]Change)) == 0 && n["run"].(changeRun).Steps[0].State == "ok" && n["run"].(changeRun).Apply == "ok"
	}) {
		t.Fatalf("the list does not clear itself: %+v", a.changesNow())
	}
	f.mu.Lock()
	killed := len(f.killed)
	f.mu.Unlock()
	if a.st.Setting(owedKey) != "" || killed == 0 {
		t.Errorf("owed %q, closed connections %d", a.st.Setting(owedKey), killed)
	}
	// stopped half-way: a new start finds the mark
	f.mu.Lock()
	f.calls = nil
	f.mu.Unlock()
	must(t, a.st.SetSetting(owedKey, "1"))
	a.changes.applyMu.Lock()
	a.retryApply()
	a.changes.applyMu.Unlock()
	if !waitFor(func() bool {
		return a.st.Setting(owedKey) == "" && slices.Contains(f.posts(), "POST /api/firewall/filter/apply")
	}) {
		t.Error("not applied after a restart")
	}
}

// Setting up finds its work done the second time and asks for nothing, but it is not in use yet.
func TestDoneBeforeIsNotCalledApplied(t *testing.T) {
	defer func(d time.Duration) { applyAgain = d }(applyAgain)
	applyAgain = time.Millisecond
	a, f, v := changesApp(t)
	must(t, a.st.SetSetting(owedKey, "1"))
	f.failApply = true
	add(t, v, "/api/pause/setup", map[string]any{})
	if ps, err := a.pauseStatus(context.Background()); err != nil || !ps.Ready {
		t.Skipf("the made-up OPNsense has no rule for pausing: %+v %v", ps, err)
	}
	if c := applyAll(t, a, v); len(c.List) != 1 || c.Run.Steps[0].State != "bad" {
		t.Errorf("%+v", c.Run)
	}
}

func TestAppliesOnlyWhatYouSaw(t *testing.T) {
	a, f, v := changesApp(t)
	add(t, v, "/api/block", map[string]any{"ip": "198.51.100.66"})
	seen := applyBody(a)
	add(t, v, "/api/block", map[string]any{"ip": "198.51.100.67"}) // another device
	want(t, "an older list", v.do("POST", "/api/changes/apply", seen), 409, "just changed")
	want(t, "no list", v.do("POST", "/api/changes/apply", `{"password":"long enough"}`), 409, "just changed")
	if len(f.posts()) != 0 {
		t.Errorf("sent: %v", f.posts())
	}
}

func TestBlockRuleIsMadeTheSecondTime(t *testing.T) {
	a, f, v := changesApp(t) // the alias is there, its rule is not
	add(t, v, "/api/block", map[string]any{"ip": "198.51.100.66", "setup": true})
	applyAll(t, a, v)
	if !slices.Contains(f.posts(), "POST /api/firewall/filter/add_rule") {
		t.Errorf("%v", f.posts())
	}
}

func TestOldKeyMakesNoNewSession(t *testing.T) {
	au, _ := testAuth(t, false)
	v := &visitor{t: t, h: au}
	v.do("POST", "/api/auth/setup", `{"new":"long enough"}`)
	f, _, _ := au.now()
	must(t, writePassword(au.path, "another one"))
	au.reload()
	w := httptest.NewRecorder()
	au.signIn(w, f.Key, true)
	v.ck = map[string]string{"fwdash": w.Result().Cookies()[0].Value}
	want(t, "made with the old key", v.do("GET", "/api/state", ""), 401, "")
}
