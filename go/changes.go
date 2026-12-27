package main

// What you change on OPNsense goes on a list first. Applying the list asks for the
// password, saves every change, and lets OPNsense apply them once, at the end.
//
// A change is a request to one of the handlers below, kept until it is applied. Those
// handlers refuse a request from outside, so nothing gets past the list. The buttons in
// notifications (acts.go) and the schedules you made (schedule.go) do not use them.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Change struct {
	ID    string          `json:"id"`
	Path  string          `json:"path"`
	Body  json.RawMessage `json:"body"`
	About string          `json:"about,omitempty"` // a name for the list, such as the address of a ban
	At    int64           `json:"at"`
	Error string          `json:"error,omitempty"` // why it did not work last time
	Saved bool            `json:"saved,omitempty"` // OPNsense has it, but did not apply it yet: see retryApply

	Undoes string `json:"undoes,omitempty"` // the change in the history that this takes back
}

type changeStep struct {
	Change
	State string `json:"state"` // wait, busy, saved (OPNsense has it, but does not use it yet), ok, bad
}

type changeRun struct {
	ID    string       `json:"id"`
	On    bool         `json:"on"`
	Since int64        `json:"since"`
	Steps []changeStep `json:"steps"`
	Apply string       `json:"apply"` // the step at the end: "" (not needed so far), wait, busy, ok, bad
}

type changeList struct {
	mu   sync.Mutex
	list []Change
	run  *changeRun
	n    int64
	do   map[string]http.HandlerFunc
	wg   sync.WaitGroup

	applyMu sync.Mutex // one at a time: applying the list, or trying a failed apply again
	left    *opnBatch  // what a failed apply still has to do
	trying  bool
}

const maxChanges = 100

type applyingKey struct{}

// changeWhen: what goes first (setting up), what OPNsense applies in one go, and what runs after that.
var changeWhen = map[string]int{
	"/api/pause/setup": 0,
	"/api/block":       1, "/api/geoip": 1, "/api/pause": 1, "/api/schedules": 1, "/api/sinkhole": 1, "/api/quarantine": 1, "/api/quarantine/approve": 1,
	"/api/crowdsec/unban": 2, "/api/service": 2,
}

// changeKey: a second change of the same thing takes the place of the first.
func changeKey(c Change) string {
	var b map[string]any
	json.Unmarshal(c.Body, &b)
	f := func(k string) string {
		if n, ok := b[k].(float64); ok {
			return strconv.FormatFloat(n, 'f', -1, 64)
		}
		return strings.ToLower(fmt.Sprint(b[k]))
	}
	switch c.Path {
	case "/api/block", "/api/pause":
		return c.Path + " " + f("ip")
	case "/api/geoip":
		return c.Path + " " + f("cc")
	case "/api/sinkhole":
		if d, _ := b["dest"].(string); d != "" {
			return c.Path + " " + f("ip") + " " + f("dest")
		}
		return c.Path + " " + f("ip")
	case "/api/quarantine/approve":
		return c.Path + " " + f("mac")
	case "/api/crowdsec/unban":
		return c.Path + " " + f("id")
	case "/api/service":
		return c.Path + " " + f("name") + " " + f("id")
	case "/api/schedules":
		if id, _ := b["id"].(string); id != "" {
			return c.Path + " " + id
		}
		return c.Path + " " + string(c.Body)
	}
	return c.Path
}

// changeRoutes adds the handlers that change OPNsense. Reading is open; a write only comes from the list.
func (a *App) changeRoutes(mux *http.ServeMux) {
	a.changes.do = map[string]http.HandlerFunc{
		"/api/block": a.handleBlock, "/api/geoip": a.handleGeoEdit, "/api/pause": a.handlePause, "/api/pause/setup": a.handlePauseSetup,
		"/api/schedules": a.handleSchedules, "/api/sinkhole": a.handleSinkhole, "/api/quarantine": a.handleQuarantine,
		"/api/quarantine/approve": a.handleApprove, "/api/crowdsec/unban": a.handleUnban, "/api/service": a.handleService,
	}
	for p, h := range a.changes.do {
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.Context().Value(applyingKey{}) == nil {
				jsonErr(w, http.StatusForbidden, "changes on OPNsense go through the list: add it with /api/changes")
				return
			}
			h(w, r)
		})
	}
	mux.HandleFunc("/api/changes", a.handleChanges)
	mux.HandleFunc("/api/changes/apply", a.handleApplyChanges)
	mux.HandleFunc("/api/changes/log", a.handleChangeLog)
}

func (a *App) loadChanges() {
	json.Unmarshal([]byte(a.st.Setting("changes")), &a.changes.list)
	a.changes.list = slices.DeleteFunc(a.changes.list, func(c Change) bool { _, ok := changeWhen[c.Path]; return !ok })
}

// changesNow is what the page shows: the list, and what is being applied or was applied last.
func (a *App) changesNow() map[string]any {
	c := &a.changes
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]any{"list": append([]Change{}, c.list...), "run": nil}
	if c.run != nil {
		r := *c.run
		r.Steps = slices.Clone(r.Steps)
		out["run"] = r
	}
	return out
}

func (a *App) sendChanges() { a.hub.Send("changes", a.changesNow()) }

// saveChanges needs the lock of the list.
func (a *App) saveChanges() error {
	b, _ := json.Marshal(a.changes.list)
	return a.st.SetSetting("changes", string(b))
}

// POST {"add":[{path, body, about}]}, {"undo":id} (from the history), {"remove":[ids]} or {"clear":true}
func (a *App) handleChanges(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, a.changesNow())
		return
	}
	var q struct {
		Add    []Change `json:"add"`
		Undo   string   `json:"undo"`
		Remove []string `json:"remove"`
		Clear  bool     `json:"clear"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&q); err != nil {
		jsonErr(w, 400, "bad request")
		return
	}
	if q.Undo != "" {
		c := a.undoChange(r.Context(), q.Undo)
		if c == nil {
			jsonErr(w, http.StatusConflict, "this can no longer be undone")
			return
		}
		q.Add = append(q.Add, *c)
	}
	for _, x := range q.Add {
		var o map[string]any
		if _, ok := changeWhen[x.Path]; !ok || len(x.Body) > 32<<10 || json.Unmarshal(x.Body, &o) != nil || o == nil || len(x.About) > 300 || len(x.Undoes) > 64 {
			jsonErr(w, 400, "this cannot go on the list of changes")
			return
		}
	}
	c := &a.changes
	c.mu.Lock()
	busy := map[string]bool{}
	if c.run != nil && c.run.On {
		for _, s := range c.run.Steps {
			busy[s.ID] = true
		}
	}
	old := slices.Clone(c.list)
	drop := func(gone func(Change) bool) (blocked bool) {
		c.list = slices.DeleteFunc(slices.Clone(c.list), func(x Change) bool {
			if !gone(x) {
				return false
			}
			blocked = blocked || busy[x.ID]
			return !busy[x.ID]
		})
		return blocked
	}
	blocked := false
	if q.Clear || len(q.Remove) > 0 {
		blocked = drop(func(x Change) bool { return q.Clear || slices.Contains(q.Remove, x.ID) })
	}
	for _, x := range q.Add {
		k := changeKey(x)
		blocked = drop(func(y Change) bool { return changeKey(y) == k }) || blocked
		c.n++
		c.list = append(c.list, Change{ID: strconv.FormatInt(time.Now().UnixMilli(), 36) + "-" + strconv.FormatInt(c.n, 36), Path: x.Path, Body: x.Body, About: x.About, Undoes: x.Undoes, At: time.Now().UnixMilli()})
	}
	var err error
	code := 400
	switch {
	case blocked:
		code, err = http.StatusConflict, errors.New("this change is being applied now")
	case len(c.list) > maxChanges:
		err = fmt.Errorf("the list is full (%d changes): apply it first", maxChanges)
	default:
		code, err = 500, a.saveChanges()
	}
	if err != nil {
		c.list = old
		c.mu.Unlock()
		jsonErr(w, code, err.Error())
		return
	}
	if c.run != nil && !c.run.On {
		c.run = nil // the result of last time is old news
	}
	c.mu.Unlock()
	a.sendChanges()
	writeJSON(w, a.changesNow())
}

// POST {"password": "…", "ids": […]} applies the whole list; ids is the list as you saw it, so
// nothing that another device just added goes along unseen. The answer comes at once; the steps come over
// the live stream, and it goes on when the page is closed.
func (a *App) handleApplyChanges(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonErr(w, 405, "POST only")
		return
	}
	var q struct {
		Password string   `json:"password"`
		IDs      []string `json:"ids"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&q); err != nil {
		jsonErr(w, 400, "bad request")
		return
	}
	if a.auth == nil {
		jsonErr(w, http.StatusForbidden, "there is no password")
		return
	}
	from := a.auth.from(r)
	if err := a.auth.verify(from, q.Password, "applying changes"); err != nil {
		passErr(w, err)
		return
	}
	c := &a.changes
	c.mu.Lock()
	if c.run != nil && c.run.On {
		c.mu.Unlock()
		jsonErr(w, http.StatusConflict, "changes are being applied already")
		return
	}
	if len(c.list) == 0 {
		c.mu.Unlock()
		jsonErr(w, http.StatusConflict, "there is nothing to apply: another device applied or discarded the list")
		return
	}
	if !slices.EqualFunc(c.list, q.IDs, func(x Change, id string) bool { return x.ID == id }) {
		c.mu.Unlock()
		jsonErr(w, http.StatusConflict, "the list just changed: look at it again, then apply it")
		return
	}
	todo := slices.Clone(c.list)
	slices.SortStableFunc(todo, func(x, y Change) int { return changeWhen[x.Path] - changeWhen[y.Path] })
	c.n++
	c.run = &changeRun{ID: strconv.FormatInt(time.Now().UnixMilli(), 36) + "-" + strconv.FormatInt(c.n, 36), On: true, Since: time.Now().UnixMilli()}
	for _, x := range todo {
		x.Error, x.Saved = "", false
		c.run.Steps = append(c.run.Steps, changeStep{x, "wait"})
		if changeWhen[x.Path] < 2 {
			c.run.Apply = "wait"
		}
	}
	c.wg.Add(1)
	c.mu.Unlock()
	log.Printf("changes: %s applies %d", from, len(todo))
	a.sendChanges()
	go a.applyChanges(todo, a.named(from.addr))
	writeJSON(w, a.changesNow())
}

func (a *App) applyChanges(todo []Change, who string) {
	c := &a.changes
	defer c.wg.Done()
	c.applyMu.Lock()
	defer c.applyMu.Unlock()
	step := func(i int, state, why string) {
		c.mu.Lock()
		c.run.Steps[i].State, c.run.Steps[i].Error = state, why
		c.mu.Unlock()
		a.sendChanges()
	}
	atEnd := func(state string) {
		c.mu.Lock()
		c.run.Apply = state
		c.mu.Unlock()
		a.sendChanges()
	}
	base := context.WithValue(context.Background(), applyingKey{}, true)
	b := &opnBatch{}
	if c.left != nil {
		b, c.left = c.left, nil
	}
	// Saved last time, but OPNsense did not apply it. A change can then find its work done
	// already and ask for nothing: it still waits for the apply at the end.
	owed := a.st.Setting(owedKey) != ""
	if owed {
		b.alias, b.filter = true, true
	}
	if changeWhen[todo[0].Path] < 2 {
		a.st.SetSetting(owedKey, "1") // until it is applied, also when fwdash stops half-way
	}
	ctx := context.WithValue(base, batchKey{}, b)
	var waits []int // saved, and done once OPNsense applies it
	i := 0
	for ; i < len(todo) && changeWhen[todo[i].Path] < 2; i++ {
		step(i, "busy", "")
		b.next()
		was := a.before(todo[i])
		answer, err := a.doChange(ctx, todo[i])
		switch {
		case err != nil:
			log.Printf("changes: %s failed: %v", todo[i].Path, err)
			step(i, "bad", err.Error())
			if b.wrote { // half of it is saved: apply that, as OPNsense would do at the next change anyway
				b.alias, b.filter = true, true
			}
		case b.asked || b.wrote || owed:
			waits = append(waits, i)
			a.noteChange(todo[i], who, was, answer, "saved")
			step(i, "saved", "")
		default:
			a.noteChange(todo[i], who, was, answer, "ok")
			step(i, "ok", "")
		}
	}
	if b.alias || b.filter {
		atEnd("busy")
		err := a.applyBatch(base, b)
		if err != nil {
			time.Sleep(applyAgain)
			err = a.applyBatch(base, b)
		}
		if err != nil {
			log.Printf("changes: saved, but OPNsense did not apply them, trying again: %v", err)
			c.left = b
		} else {
			a.st.SetSetting(owedKey, "")
			a.notedApplied()
		}
		for _, k := range waits {
			if err != nil {
				c.mu.Lock()
				c.run.Steps[k].Saved = true
				c.mu.Unlock()
				step(k, "bad", "saved on OPNsense, but not in use yet. fwdash keeps trying to apply it ("+err.Error()+")")
			} else {
				step(k, "ok", "")
			}
		}
		atEnd(map[bool]string{true: "ok", false: "bad"}[err == nil])
	} else {
		a.st.SetSetting(owedKey, "")
		atEnd("")
	}
	for ; i < len(todo); i++ {
		step(i, "busy", "")
		was := a.before(todo[i])
		if answer, err := a.doChange(base, todo[i]); err != nil {
			log.Printf("changes: %s failed: %v", todo[i].Path, err)
			step(i, "bad", err.Error())
		} else {
			a.noteChange(todo[i], who, was, answer, "ok")
			step(i, "ok", "")
		}
	}
	c.mu.Lock()
	was := map[string]changeStep{}
	for _, s := range c.run.Steps {
		was[s.ID] = s
	}
	c.list = slices.DeleteFunc(slices.Clone(c.list), func(x Change) bool { s, ok := was[x.ID]; return ok && s.State != "bad" })
	for k := range c.list {
		if s, ok := was[c.list[k].ID]; ok {
			c.list[k].Error, c.list[k].Saved = s.Error, s.Saved
		}
	}
	if err := a.saveChanges(); err != nil {
		log.Printf("changes: %v", err)
	}
	c.run.On = false
	c.mu.Unlock()
	a.sendChanges()
	if c.left != nil {
		a.retryApply()
	}
}

const owedKey = "changesOwed" // set while OPNsense has something saved that it did not apply yet

var applyAgain, applyLater = 2 * time.Second, 15 * time.Second

// retryApply goes on until OPNsense applies what is saved: fwdash shows those changes as made
// (a paused device, for example), so they must not stay without effect. It needs applyMu.
func (a *App) retryApply() {
	c := &a.changes
	if c.trying || a.st.Setting(owedKey) == "" {
		return
	}
	if c.left == nil { // fwdash was stopped half-way
		c.left = &opnBatch{alias: true, filter: true}
	}
	c.trying = true
	first := applyLater
	go func() {
		for wait := first; ; wait = min(wait*2, 5*time.Minute) {
			time.Sleep(wait)
			if a.applyLeft() {
				return
			}
		}
	}()
}

func (a *App) applyLeft() (done bool) {
	c := &a.changes
	c.applyMu.Lock()
	defer c.applyMu.Unlock()
	if c.left != nil {
		if err := a.applyBatch(context.Background(), c.left); err != nil {
			return false
		}
		log.Printf("changes: OPNsense applied what was saved")
		a.st.SetSetting(owedKey, "")
		a.notedApplied()
	} // else a new run did it
	c.left, c.trying = nil, false
	c.mu.Lock()
	c.list = slices.DeleteFunc(slices.Clone(c.list), func(x Change) bool { return x.Saved })
	if err := a.saveChanges(); err != nil {
		log.Printf("changes: %v", err)
	}
	if c.run != nil {
		for i := range c.run.Steps {
			if s := &c.run.Steps[i]; s.Saved {
				s.State, s.Error, s.Saved = "ok", "", false
			}
		}
		if c.run.Apply == "bad" {
			c.run.Apply = "ok"
		}
	}
	c.mu.Unlock()
	a.sendChanges()
	return true
}

// answer keeps what a handler says.
type answer struct {
	h    http.Header
	code int
	b    bytes.Buffer
}

func (w *answer) Header() http.Header         { return w.h }
func (w *answer) WriteHeader(code int)        { w.code = code }
func (w *answer) Write(p []byte) (int, error) { return w.b.Write(p) }

func (a *App) doChange(ctx context.Context, c Change) (body []byte, err error) {
	defer func() {
		if x := recover(); x != nil { // one change must not take fwdash down, or leave the list busy for ever
			err = fmt.Errorf("fwdash could not do this: %v", x)
		}
	}()
	h := a.changes.do[c.Path]
	if h == nil {
		return nil, errors.New("unknown change")
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Path, bytes.NewReader(c.Body))
	if err != nil {
		return nil, err
	}
	w := &answer{h: http.Header{}, code: 200}
	h(w, r)
	var res struct {
		OK     *bool  `json:"ok"`
		Error  string `json:"error"`
		Result string `json:"result"`
	}
	json.Unmarshal(w.b.Bytes(), &res)
	switch {
	case w.code != 200 && res.Error != "":
		return nil, errors.New(res.Error)
	case w.code != 200:
		return nil, fmt.Errorf("fwdash answered %d", w.code)
	case res.OK != nil && !*res.OK:
		if res.Result == "" {
			res.Result = "OPNsense did not do it"
		}
		return nil, errors.New(res.Result)
	}
	return w.b.Bytes(), nil
}

// ---------- one apply for many changes ----------

type batchKey struct{}

// opnBatch collects the requests to apply aliases and rules, and what has to follow them.
type opnBatch struct {
	alias, filter, again bool // again: aliases were deleted after the rules that used them
	asked, rules, wrote  bool // by the change that runs now
	after                []func(context.Context)
}

func (b *opnBatch) next() { b.asked, b.rules, b.wrote = false, false, false }

func (b *opnBatch) take(path string) bool {
	switch path {
	case "/api/firewall/alias/reconfigure":
		b.alias, b.asked, b.again = true, true, b.again || b.rules
	case "/api/firewall/filter/apply":
		b.filter, b.asked, b.rules = true, true, true
	default:
		b.wrote = b.wrote || strings.HasPrefix(path, "/api/firewall/") && !strings.HasPrefix(path, "/api/firewall/alias_util/")
		return false
	}
	return true
}

func batchOf(ctx context.Context) *opnBatch {
	b, _ := ctx.Value(batchKey{}).(*opnBatch)
	return b
}

// afterApply runs f now, or in a list of changes once OPNsense applied them: closing
// connections before the new rules work would let them come straight back.
func afterApply(ctx context.Context, f func(context.Context)) {
	if b := batchOf(ctx); b != nil {
		b.after = append(b.after, f)
		return
	}
	f(ctx)
}

func (a *App) applyBatch(ctx context.Context, b *opnBatch) error {
	for _, x := range []struct {
		on   *bool
		path string
	}{{&b.alias, "/api/firewall/alias/reconfigure"}, {&b.filter, "/api/firewall/filter/apply"}, {&b.again, "/api/firewall/alias/reconfigure"}} {
		if !*x.on {
			continue
		}
		c, cancel := context.WithTimeout(ctx, 60*time.Second)
		err := a.opn.Post(c, x.path, nil, nil)
		cancel()
		if err != nil {
			return err
		}
		*x.on = false
	}
	for _, f := range b.after {
		c, cancel := context.WithTimeout(ctx, 30*time.Second)
		f(c)
		cancel()
	}
	b.after = nil
	return nil
}
