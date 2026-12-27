package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

type logView struct {
	List []loggedChange `json:"list"`
	More bool           `json:"more"`
}

func history(t *testing.T, v *visitor, q string) logView {
	t.Helper()
	w := v.do("GET", "/api/changes/log"+q, "")
	want(t, "the history", w, 200, `"list":[`)
	var l logView
	must(t, json.Unmarshal(w.Body.Bytes(), &l))
	return l
}

func undo(t *testing.T, a *App, v *visitor, id string) changesView {
	t.Helper()
	want(t, "undo", v.do("POST", "/api/changes", fmt.Sprintf(`{"undo":%q}`, id)), 200, `"undoes":`)
	return applyAll(t, a, v)
}

func TestHistoryAndUndo(t *testing.T) {
	a, f, v := changesApp(t)
	a.custom = map[string]string{"192.0.2.1": "sofa-tablet"}
	a.pollBlocked(context.Background())
	add(t, v, "/api/block", map[string]any{"ip": "198.51.100.66"})
	add(t, v, "/api/pause", map[string]any{"ip": "192.168.1.10", "minutes": 60})
	applyAll(t, a, v)
	l := history(t, v, "").List
	if len(l) != 2 || l[0].Path != "/api/pause" || l[1].Path != "/api/block" || !l[0].CanUndo || !l[1].CanUndo || l[0].State != "ok" || l[1].Who != "sofa-tablet (192.0.2.1)" {
		t.Fatalf("%+v", l)
	}
	// an undo waits for the password like everything else
	block := l[1]
	want(t, "undo", v.do("POST", "/api/changes", fmt.Sprintf(`{"undo":%q}`, block.ID)), 200, `"remove":true`)
	if f.list(blocklistAlias) != "198.51.100.66" {
		t.Fatal("done without the password")
	}
	applyAll(t, a, v)
	if got := f.list(blocklistAlias); got != "" {
		t.Errorf("still blocked: %q", got)
	}
	l = history(t, v, "").List
	if len(l) != 3 || l[2].Undone == 0 || l[2].CanUndo || !l[0].CanUndo {
		t.Errorf("after the undo: %+v", l)
	}
	want(t, "a second time", v.do("POST", "/api/changes", fmt.Sprintf(`{"undo":%q}`, block.ID)), 409, "no longer")
	want(t, "unknown", v.do("POST", "/api/changes", `{"undo":"x"}`), 409, "no longer")
	// and the undo can be undone
	undo(t, a, v, l[0].ID)
	if got := f.list(blocklistAlias); got != "198.51.100.66" {
		t.Errorf("not blocked again: %q", got)
	}
	undo(t, a, v, l[1].ID)
	if got := f.list(pauseAlias); got != "" {
		t.Errorf("still paused: %q", got)
	}
	// pages
	if p := history(t, v, "?max=2"); len(p.List) != 2 || !p.More {
		t.Errorf("%+v", p)
	} else if p = history(t, v, fmt.Sprintf("?max=50&before=%d", p.List[1].N)); len(p.List) != 3 || p.More {
		t.Errorf("%+v", p)
	}
}

func TestHistoryOfSchedules(t *testing.T) {
	a, _, v := changesApp(t)
	s := map[string]any{"mac": "00:11:22:00:00:01", "ip": "192.168.1.10", "days": []int{1, 2}, "from": "21:00", "to": "07:00", "enabled": true}
	add(t, v, "/api/schedules", s)
	applyAll(t, a, v)
	if len(a.more.Schedules) != 1 {
		t.Fatal("no schedule")
	}
	s["id"], s["enabled"] = a.more.Schedules[0].ID, false
	add(t, v, "/api/schedules", s)
	applyAll(t, a, v)
	l := history(t, v, "").List
	if len(l) != 2 || l[1].CanUndo || !l[0].CanUndo { // the making can only be undone once the later change is
		t.Fatalf("%+v", l)
	}
	undo(t, a, v, l[0].ID)
	if !a.more.Schedules[0].Enabled {
		t.Error("not switched on again")
	}
	add(t, v, "/api/schedules", map[string]any{"id": s["id"], "ip": "192.168.1.10", "delete": true})
	applyAll(t, a, v)
	if len(a.more.Schedules) != 0 {
		t.Fatal("not deleted")
	}
	undo(t, a, v, history(t, v, "").List[0].ID)
	if len(a.more.Schedules) != 1 || a.more.Schedules[0].From != "21:00" || !slices.Equal(a.more.Schedules[0].Days, []int{1, 2}) {
		t.Errorf("not back: %+v", a.more.Schedules)
	}
	undo(t, a, v, history(t, v, "").List[0].ID)
	if len(a.more.Schedules) != 0 {
		t.Error("the undo of making it leaves it there")
	}
}

func TestUndoOf(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	until := func(d time.Duration) *int64 { x := now.Add(d).UnixMilli(); return &x }
	yes, none := true, int64(0)
	for _, x := range []struct {
		name, path, body string
		was              wasBefore
		ago              time.Duration
		want             string
	}{
		{"country", "/api/geoip", `{"cc":"BR","block":false}`, wasBefore{}, 0, `/api/geoip {"block":true,"cc":"BR"}`},
		{"unblock", "/api/block", `{"ip":"198.51.100.1","remove":true}`, wasBefore{}, 0, `/api/block {"ip":"198.51.100.1"}`},
		{"a pause that is over", "/api/pause", `{"ip":"192.168.1.10","minutes":60}`, wasBefore{}, 2 * time.Hour, ""},
		{"a pause that runs", "/api/pause", `{"ip":"192.168.1.10","minutes":60}`, wasBefore{}, 30 * time.Minute, `/api/pause {"ip":"192.168.1.10","resume":true}`},
		{"a pause without an end", "/api/pause", `{"ip":"192.168.1.10"}`, wasBefore{}, 200 * time.Hour, `/api/pause {"ip":"192.168.1.10","resume":true}`},
		{"resumed too early", "/api/pause", `{"ip":"192.168.1.10","resume":true}`, wasBefore{Until: until(20 * time.Minute)}, time.Minute, `/api/pause {"ip":"192.168.1.10","minutes":20}`},
		{"resumed, it would be over", "/api/pause", `{"ip":"192.168.1.10","resume":true}`, wasBefore{Until: until(-time.Minute)}, time.Hour, ""},
		{"resumed, without an end", "/api/pause", `{"ip":"192.168.1.10","resume":true}`, wasBefore{Until: &none}, time.Hour, `/api/pause {"ip":"192.168.1.10","minutes":0}`},
		{"was paused already", "/api/pause", `{"ip":"192.168.1.10"}`, wasBefore{Same: true}, 0, ""},
		{"allow now", "/api/schedules", `{"id":"a","skip":true}`, wasBefore{Sched: &PauseSchedule{ID: "a", IP: "192.168.1.10"}, SkipEnd: *until(time.Hour)}, 0, `/api/schedules {"id":"a","ip":"192.168.1.10","skip":false}`},
		{"allow now, over", "/api/schedules", `{"id":"a","skip":true}`, wasBefore{Sched: &PauseSchedule{ID: "a"}, SkipEnd: *until(-time.Hour)}, 0, ""},
		{"sinkhole", "/api/sinkhole", `{"ip":"192.168.1.10","dest":"x.example.com"}`, wasBefore{}, 0, `/api/sinkhole {"dest":"x.example.com","ip":"192.168.1.10","remove":true}`},
		{"out of the sinkhole", "/api/sinkhole", `{"ip":"192.168.1.10","dest":"x.example.com","remove":true}`, wasBefore{Log: &yes}, 0, `/api/sinkhole {"dest":"x.example.com","ip":"192.168.1.10","log":true}`},
		{"holding back", "/api/quarantine", `{"on":true,"nets":["opt2"]}`, wasBefore{Quar: &Quarantine{}}, 0, `/api/quarantine {"on":false,"nets":[],"never":[]}`},
		{"approved", "/api/quarantine/approve", `{"mac":"00:11:22:00:00:03"}`, wasBefore{IP: "192.168.70.20"}, 0, `/api/pause {"ip":"192.168.70.20","minutes":0}`},
		{"stopped", "/api/service", `{"name":"unbound","id":"","action":"stop"}`, wasBefore{}, 0, `/api/service {"action":"start","id":"","name":"unbound"}`},
		{"restarted", "/api/service", `{"name":"unbound","action":"restart"}`, wasBefore{}, 0, ""},
		{"unbanned", "/api/crowdsec/unban", `{"id":7}`, wasBefore{}, 0, ""},
		{"set up", "/api/pause/setup", `{}`, wasBefore{}, 0, ""},
	} {
		l := loggedChange{ID: "i", TS: now.Add(-x.ago).UnixMilli(), Path: x.path, Body: json.RawMessage(x.body), State: "ok", newest: true, was: x.was}
		got := ""
		if c := undoOf(l, now); c != nil {
			got = c.Path + " " + string(c.Body)
			if _, ok := changeWhen[c.Path]; !ok || c.Undoes != "i" {
				t.Errorf("%s: %+v", x.name, c)
			}
		}
		if got != x.want {
			t.Errorf("%s: %s, want %s", x.name, got, x.want)
		}
		for _, no := range []func(*loggedChange){func(l *loggedChange) { l.newest = false }, func(l *loggedChange) { l.Undone = 1 }, func(l *loggedChange) { l.State = "saved" }} {
			m := l
			no(&m)
			if undoOf(m, now) != nil {
				t.Errorf("%s: an undo where there is none: %+v", x.name, m)
			}
		}
	}
}

// Saved but not in use yet: one line in the history, that is right in the end.
func TestHistoryOfAFailedApply(t *testing.T) {
	defer func(d, l time.Duration) { applyAgain, applyLater = d, l }(applyAgain, applyLater)
	applyAgain, applyLater = time.Millisecond, time.Hour
	a, f, v := changesApp(t)
	f.failApply = true
	add(t, v, "/api/block", map[string]any{"ip": "198.51.100.66"})
	applyAll(t, a, v)
	if l := history(t, v, "").List; len(l) != 1 || l[0].State != "saved" || l[0].CanUndo {
		t.Fatalf("%+v", l)
	}
	f.mu.Lock()
	f.failApply = false
	f.mu.Unlock()
	applyAll(t, a, v)
	if l := history(t, v, "").List; len(l) != 1 || l[0].State != "ok" || !l[0].CanUndo {
		t.Fatalf("%+v", l)
	}
	// what did not work at all is not in it
	f.mu.Lock()
	f.fail = true
	f.mu.Unlock()
	add(t, v, "/api/block", map[string]any{"ip": "198.51.100.67"})
	applyAll(t, a, v)
	if l := history(t, v, "").List; len(l) != 1 {
		t.Errorf("%+v", l)
	}
}

func TestHistoryOfAButton(t *testing.T) {
	a, f, v := changesApp(t)
	f.arp = append(f.arp, arpRow("192.168.70.20", "00:11:22:00:00:03", "IOT"))
	must(t, a.pollDevices(context.Background()))
	for _, x := range []Act{{Kind: "block", Target: "198.51.100.9"}, {Kind: "pause", Target: "00:11:22:00:00:01"}, {Kind: "approve", Target: "00:11:22:00:00:03"}, {Kind: "test"}} {
		code, err := a.st.newCode(x, time.Now())
		must(t, err)
		want(t, x.Kind, v.do("POST", actPath+code, ""), 200, "")
	}
	l := history(t, v, "").List
	if len(l) != 3 || l[0].Path != "/api/quarantine/approve" || l[1].Path != "/api/pause" || l[2].Path != "/api/block" || !strings.Contains(l[0].Who, "ntfy") {
		t.Fatalf("%+v", l)
	}
	undo(t, a, v, l[0].ID)
	if !slices.Contains(strings.Fields(f.list(pauseAlias)), "192.168.70.20") {
		t.Errorf("the device has internet: %q", f.list(pauseAlias))
	}
}

func TestHistoryIsNotEndless(t *testing.T) {
	a, _ := newTestApp(t)
	tx, err := a.st.db.Begin()
	must(t, err)
	for i := range keepLogged + 5 {
		tx.Exec(`INSERT INTO change_log(id, ts, who, path, body, about, k, was, state, undone) VALUES(?,0,'','/api/block','{}','','','{}','ok',0)`, fmt.Sprint(i))
	}
	must(t, tx.Commit())
	a.noteChange(Change{ID: "last", Path: "/api/block", Body: json.RawMessage(`{"ip":"198.51.100.1"}`)}, "x", wasBefore{}, nil, "ok")
	var n int
	a.st.db.QueryRow(`SELECT COUNT(*) FROM change_log`).Scan(&n)
	if n != keepLogged {
		t.Errorf("%d kept", n)
	}
}

// ---------- wrong passwords ----------

func TestWrongPasswordsAreToldAndCountedBehindTheProxy(t *testing.T) {
	a, _, _ := changesApp(t)
	a.fwIPs = map[string]bool{"192.168.1.1": true}
	a.custom = map[string]string{"192.168.1.20": "sofa-tablet"}
	a.watchSignIns(a.auth)
	guard := newGuard(a.auth, "example.com")
	bad, good := `{"password":"wrong"}`, `{"password":"long enough"}`
	one := &visitor{t: t, h: guard, ip: "192.168.1.1", fwd: []string{"192.168.1.20"}}
	for range 4 {
		want(t, "wrong", one.do("POST", "/api/auth/login", bad), 403, "Wrong")
	}
	if n := notes(t, a.st, "fwdash_login"); len(n) != 0 {
		t.Errorf("told too early: %q", n)
	}
	want(t, "wrong", one.do("POST", "/api/auth/login", bad), 403, "Wrong")
	want(t, "it waits", one.do("POST", "/api/auth/login", good), 429, "")
	if n := notes(t, a.st, "fwdash_login"); len(n) != 1 || !strings.Contains(n[0], "5 wrong passwords in a row from sofa-tablet (192.168.1.20), the last one for signing in") || !strings.Contains(n[0], "wait a minute") {
		t.Errorf("%q", n)
	}
	// somebody else on the same proxy goes on
	two := &visitor{t: t, h: guard, ip: "192.168.1.1", fwd: []string{"192.168.1.21"}}
	want(t, "another device", two.do("POST", "/api/auth/login", good), 200, "")
	// an address that the sender wrote itself stands in front of the one the proxy adds
	one.fwd = []string{"192.168.1.99", "192.168.1.98, 192.168.1.20"}
	want(t, "a made-up address", one.do("POST", "/api/auth/login", good), 429, "")
	// only the proxy is believed
	three := &visitor{t: t, h: guard, ip: "192.168.1.30", fwd: []string{"192.168.1.40"}}
	for i := range 5 {
		three.fwd = []string{fmt.Sprintf("192.168.1.%d", 40+i)}
		want(t, "not a proxy", three.do("POST", "/api/auth/login", bad), 403, "")
	}
	want(t, "not a proxy", three.do("POST", "/api/auth/login", good), 429, "")
}

// When the address is made up every time, the proxy as a whole has to wait in the end.
func TestMadeUpAddressesDoNotGetPastTheWait(t *testing.T) {
	a, _, _ := changesApp(t)
	a.proxies = []*net.IPNet{cidr("192.0.2.80/32")}
	a.watchSignIns(a.auth)
	v := &visitor{t: t, h: newGuard(a.auth, "example.com"), ip: "192.0.2.80"}
	tried := 0
	for i := range 60 {
		v.fwd = []string{fmt.Sprintf("203.0.113.%d", i)}
		if v.do("POST", "/api/auth/login", `{"password":"wrong"}`).Code == 403 {
			tried++
		}
	}
	if tried != 4*maxFails {
		t.Errorf("%d guesses", tried)
	}
}

// Slow guessing never has to wait, but it is told.
func TestSlowGuessesAreTold(t *testing.T) {
	au, _ := testAuth(t, false)
	must(t, writePassword(au.path, "long enough"))
	au.reload()
	var told []int
	au.warn = func(_ caller, n int, _ string) { told = append(told, n) }
	c := caller{addr: "192.0.2.7"}
	for range 10 {
		if err := au.verify(c, "wrong", ""); err != errWrongPass {
			t.Fatal(err)
		}
		au.fails[c.key()].last = time.Now().Add(-2 * time.Minute)
	}
	if !slices.Equal(told, []int{5, 10}) {
		t.Errorf("told at %v", told)
	}
	must(t, au.verify(c, "long enough", ""))
	au.verify(c, "wrong", "")
	if len(told) != 2 {
		t.Errorf("a right one starts it over: %v", told)
	}
}

// ---------- the same machine with a new made-up MAC address ----------

func TestKnownMachineWithAnotherMACIsNotNew(t *testing.T) {
	a, f := heldApp(t)
	ctx := context.Background()
	f.kea = []map[string]any{{"address": "192.168.1.10", "hwaddr": "00:11:22:00:00:01", "if_descr": "LAN", "state": 0}}
	// a server with its own card and a made-up address for its containers, at one address
	f.arp = append(f.arp, arpRow("192.168.1.48", "02:00:00:00:00:01", "LAN"))
	must(t, a.pollDevices(ctx))
	told := len(notes(t, a.st, "new_device"))
	old := time.Now().Add(-90 * 24 * time.Hour).UnixMilli()
	a.st.db.Exec(`UPDATE devices SET first_seen=? WHERE mac='02:00:00:00:00:01'`, old)
	a.st.db.Exec(`INSERT INTO devices VALUES('00:11:22:00:00:48',?,?,'192.168.1.48','','Example','LAN')`, old, old)
	a.more.Watch["02:00:00:00:00:01"] = true
	for _, mac := range []string{"02:00:00:00:00:02", "02:00:00:00:00:03"} { // two restarts
		f.arp[len(f.arp)-1] = arpRow("192.168.1.48", mac, "LAN")
		must(t, a.pollDevices(ctx))
		if d := a.devices[mac]; d.FirstSeen != old {
			t.Errorf("%s is first seen %d, want %d", mac, d.FirstSeen, old)
		}
		if !a.more.Watch[mac] || len(a.more.Watch) != 1 || !strings.Contains(a.st.Setting("watch"), mac) {
			t.Errorf("the watch did not move along: %v", a.more.Watch)
		}
	}
	if n := notes(t, a.st, "new_device"); len(n) != told {
		t.Errorf("told as new: %q", n)
	}
	for _, d := range a.deviceList() {
		if d.IP == "192.168.1.48" && d.New {
			t.Error("marked as new")
		}
	}
	// a factory address at the same place is another machine, and so is one with a DHCP lease
	f.arp[len(f.arp)-1] = arpRow("192.168.1.48", "00:11:22:00:00:77", "LAN")
	must(t, a.pollDevices(ctx))
	f.kea = append(f.kea, map[string]any{"address": "192.168.1.48", "hwaddr": "02:00:00:00:00:99", "if_descr": "LAN", "state": 0})
	f.arp[len(f.arp)-1] = arpRow("192.168.1.48", "02:00:00:00:00:99", "LAN")
	must(t, a.pollDevices(ctx))
	if n := notes(t, a.st, "new_device"); len(n) != told+2 {
		t.Errorf("%d told, want 2 more than %d: %q", len(n), told, n)
	}
}
