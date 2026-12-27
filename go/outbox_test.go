package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// teamsServer is a Teams webhook that answers with the given status codes in turn
// (the last one for ever) and keeps the text of the messages it accepted.
type teamsServer struct {
	*httptest.Server
	mu    sync.Mutex
	codes []int
	delay time.Duration
	calls int
	got   []string
}

func newTeams(t *testing.T, codes ...int) *teamsServer {
	t.Helper()
	ts := &teamsServer{codes: codes}
	ts.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		time.Sleep(ts.delay)
		ts.mu.Lock()
		defer ts.mu.Unlock()
		code := ts.codes[min(ts.calls, len(ts.codes)-1)]
		ts.calls++
		if code < 300 {
			ts.got = append(ts.got, cardText(b))
		}
		w.WriteHeader(code)
	}))
	t.Cleanup(ts.Close)
	return ts
}

// cardText gives the lines of a Teams card.
func cardText(b []byte) string {
	var m struct {
		Attachments []struct {
			Content struct {
				Body []struct{ Text string }
			}
		}
	}
	json.Unmarshal(b, &m)
	var lines []string
	for _, a := range m.Attachments {
		for _, x := range a.Content.Body {
			lines = append(lines, x.Text)
		}
	}
	return strings.Join(lines, "\n")
}

func (ts *teamsServer) messages() []string {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return append([]string(nil), ts.got...)
}

func (ts *teamsServer) attempts() int {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.calls
}

// teamsNotifier sends to url and has no quiet hours.
func teamsNotifier(st *Store, url string) *Notifier {
	n := NewNotifier(st, NewHub())
	n.cfg.TeamsURL, n.cfg.QuietOff = url, true
	return n
}

func fireWAN(n *Notifier) { n.Fire("wan_down", "wan", "WAN problem", "wan1 is down", true) }

func shownAs(st *Store) string { return st.Notifications(0, 1)[0].Sent }

func TestFailedMessageIsSentLater(t *testing.T) {
	for name, code := range map[string]int{"Teams has an error": 503, "Teams is busy": 429, "the webhook is refused": 404} {
		t.Run(name, func(t *testing.T) {
			st, now, ctx := testApp(t).st, time.Now(), context.Background()
			ts := newTeams(t, code, 200)
			n := teamsNotifier(st, ts.URL)
			fireWAN(n)
			n.deliverDue(ctx, now)
			if s := shownAs(st); s != sentRetrying {
				t.Fatalf("after the failure, shown as %q", s)
			}
			n.deliverDue(ctx, now.Add(10*time.Minute))
			if m := ts.messages(); len(m) != 1 || !strings.Contains(m[0], "wan1 is down") {
				t.Fatalf("Teams got %q", m)
			}
			if s := shownAs(st); s != "Teams" {
				t.Fatalf("after the delivery, shown as %q", s)
			}
		})
	}
}

func TestDeliveredMessageIsNotSentAgain(t *testing.T) {
	st, now, ctx := testApp(t).st, time.Now(), context.Background()
	ts := newTeams(t, 200)
	n := teamsNotifier(st, ts.URL)
	fireWAN(n)
	n.deliverDue(ctx, now)
	n.deliverDue(ctx, now.Add(time.Hour))
	if a := ts.attempts(); a != 1 {
		t.Fatalf("sent %d times", a)
	}
}

func TestRetryWaitsBetweenAttempts(t *testing.T) {
	st, now, ctx := testApp(t).st, time.Now(), context.Background()
	ts := newTeams(t, 503)
	n := teamsNotifier(st, ts.URL)
	fireWAN(n)
	for s := 0; s <= 3600; s += 10 { // an hour, as often as Run looks
		n.deliverDue(ctx, now.Add(time.Duration(s)*time.Second))
	}
	if a := ts.attempts(); a < 10 || a > 20 {
		t.Fatalf("%d attempts in an hour, want one every few minutes", a)
	}
}

func TestWaitingMessageSurvivesARestart(t *testing.T) {
	st, now, ctx := testApp(t).st, time.Now(), context.Background()
	n := teamsNotifier(st, newTeams(t, 503).URL)
	fireWAN(n)
	n.deliverDue(ctx, now)
	up := newTeams(t, 200)
	teamsNotifier(st, up.URL).deliverDue(ctx, now.Add(10*time.Minute))
	if m := up.messages(); len(m) != 1 || !strings.Contains(m[0], "wan1 is down") {
		t.Fatalf("after the restart Teams got %q", m)
	}
}

func TestRetryStopsAfterADay(t *testing.T) {
	st, now, ctx := testApp(t).st, time.Now(), context.Background()
	ts := newTeams(t, 503)
	n := teamsNotifier(st, ts.URL)
	fireWAN(n)
	n.deliverDue(ctx, now.Add(25*time.Hour))
	if s := shownAs(st); s != sentFailed {
		t.Fatalf("shown as %q", s)
	}
	before := ts.attempts()
	n.deliverDue(ctx, now.Add(26*time.Hour))
	if ts.attempts() != before {
		t.Fatal("still trying")
	}
}

func TestLateMessageTellsWhenItHappened(t *testing.T) {
	st, now, ctx := testApp(t).st, time.Now(), context.Background()
	ts := newTeams(t, 503, 200)
	n := teamsNotifier(st, ts.URL)
	fireWAN(n)
	at := time.UnixMilli(st.Notifications(0, 1)[0].TS).Format("2 Jan 15:04")
	n.deliverDue(ctx, now)
	n.deliverDue(ctx, now.Add(10*time.Minute))
	if m := ts.messages(); len(m) != 1 || !strings.Contains(m[0], at) {
		t.Fatalf("no %q in %q", at, m)
	}
}

func TestUnreachableTeamsIsTriedOncePerRound(t *testing.T) {
	st := testApp(t).st
	ts := newTeams(t, 503)
	n := teamsNotifier(st, ts.URL)
	for i := range 5 {
		n.Fire("threat_high", "threat:"+strconv.Itoa(i), "High-severity threat", "from 203.0.113."+strconv.Itoa(i), true)
	}
	n.deliverDue(context.Background(), time.Now())
	if a := ts.attempts(); a != 1 {
		t.Fatalf("%d attempts for 5 alerts", a)
	}
}

// After an outage the channel gets one message with what it missed, not dozens.
func TestManyLateMessagesBecomeOne(t *testing.T) {
	st, now, ctx := testApp(t).st, time.Now(), context.Background()
	ts := newTeams(t, 503)
	n := teamsNotifier(st, ts.URL)
	for i := range 30 { // one every 20 seconds
		n.Fire("threat_high", "threat:"+strconv.Itoa(i), "High-severity threat", "from 203.0.113."+strconv.Itoa(i)+"\ndetails", true)
		n.deliverDue(ctx, now.Add(time.Duration(i)*20*time.Second))
	}
	ts.mu.Lock()
	ts.codes = []int{200}
	ts.mu.Unlock()
	for s := 600; s <= 1200; s += 10 {
		n.deliverDue(ctx, now.Add(time.Duration(s)*time.Second))
	}
	m := ts.messages()
	if len(m) != 1 {
		t.Fatalf("%d messages", len(m))
	}
	for i := range 30 {
		if !strings.Contains(m[0]+"\n", "from 203.0.113."+strconv.Itoa(i)+"\n") {
			t.Fatalf("alert %d is missing in %q", i, m[0])
		}
	}
	for _, x := range st.Notifications(0, 50) {
		if x.Sent != "Teams" {
			t.Fatalf("%s shown as %q", x.Body, x.Sent)
		}
	}
}

// When the database cannot note a delivery, the same message must not go out every round.
func TestDeliveredOnceWhenItCannotBeNoted(t *testing.T) {
	st, now, ctx := testApp(t).st, time.Now(), context.Background()
	ts := newTeams(t, 200)
	n := teamsNotifier(st, ts.URL)
	fireWAN(n)
	for _, op := range []string{"DELETE", "UPDATE"} {
		if _, err := st.db.Exec(`CREATE TRIGGER full_` + op + ` BEFORE ` + op + ` ON outbox BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
			t.Fatal(err)
		}
	}
	for s := 0; s < 100; s += 10 {
		n.deliverDue(ctx, now.Add(time.Duration(s)*time.Second))
	}
	if a := ts.attempts(); a != 1 {
		t.Fatalf("sent %d times", a)
	}
}

// One message Teams does not take must not hold up the others.
func TestRefusedMessageDoesNotBlockTheOthers(t *testing.T) {
	st, now, ctx := testApp(t).st, time.Now(), context.Background()
	ts := newTeams(t, 400, 200)
	n := teamsNotifier(st, ts.URL)
	fireWAN(n)
	n.Fire("service_down", "svc", "Service stopped", "unbound is down", true)
	n.deliverDue(ctx, now)
	if m := ts.messages(); len(m) != 1 || !strings.Contains(m[0], "unbound") {
		t.Fatalf("Teams got %q", m)
	}
}

func TestDeletedNotificationIsNotSent(t *testing.T) {
	for name, all := range map[string]bool{"one": false, "clear all": true} {
		t.Run(name, func(t *testing.T) {
			st, now, ctx := testApp(t).st, time.Now(), context.Background()
			ts := newTeams(t, 503, 200)
			n := teamsNotifier(st, ts.URL)
			fireWAN(n)
			n.deliverDue(ctx, now)
			id := st.Notifications(0, 1)[0].ID
			if all {
				id = 0
			}
			st.DeleteNotifications(id)
			n.deliverDue(ctx, now.Add(10*time.Minute))
			if a := ts.attempts(); a != 1 {
				t.Fatalf("%d attempts: tried again after it was deleted", a)
			}
		})
	}
}

// A message that failed just before the quiet hours waits until they are over.
func TestRetryRespectsQuietHours(t *testing.T) {
	st, ctx := testApp(t).st, context.Background()
	ts := newTeams(t, 503, 200)
	n := teamsNotifier(st, ts.URL)
	n.Fire("new_device", "dev", "New device", "nas", false)
	now := time.Now()
	n.deliverDue(ctx, now)
	at := func(d time.Duration) string { return now.Add(d).Format("15:04") }
	n.cfg.QuietOff, n.cfg.QuietFrom, n.cfg.QuietTo = false, at(5*time.Minute), at(3*time.Hour)
	n.deliverDue(ctx, now.Add(time.Hour))
	if a := ts.attempts(); a != 1 {
		t.Fatal("sent in quiet hours")
	}
	n.deliverDue(ctx, now.Add(4*time.Hour))
	if m := ts.messages(); len(m) != 1 {
		t.Fatalf("after the quiet hours Teams got %q", m)
	}
}

// Fire is called while the firewall log and state are read: Teams must not hold that up.
func TestFireDoesNotWaitForTeams(t *testing.T) {
	st := testApp(t).st
	ts := newTeams(t, 200)
	ts.delay = time.Second
	n := teamsNotifier(st, ts.URL)
	start := time.Now()
	fireWAN(n)
	if d := time.Since(start); d > 700*time.Millisecond {
		t.Fatalf("waited %s", d)
	}
}

func waitFor(ok func() bool) bool {
	for range 150 {
		if ok() {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

func TestRunSendsAtOnce(t *testing.T) {
	st := testApp(t).st
	ts := newTeams(t, 200)
	n := teamsNotifier(st, ts.URL)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { n.Run(ctx); close(done) }()
	time.Sleep(50 * time.Millisecond) // Run is waiting for work now
	fireWAN(n)
	if !waitFor(func() bool { return len(ts.messages()) == 1 && shownAs(st) == "Teams" }) {
		t.Errorf("Teams got %q, shown as %q", ts.messages(), shownAs(st))
	}
	cancel()
	<-done
}

// A full disk or a broken database must not silence the alerts.
func TestAlertGoesOutWithoutTheDatabase(t *testing.T) {
	st := testApp(t).st
	ts := newTeams(t, 200)
	n := teamsNotifier(st, ts.URL)
	st.Close()
	fireWAN(n)
	if !waitFor(func() bool { return len(ts.messages()) == 1 }) {
		t.Fatal("not sent")
	}
}

func TestWithoutWebhookNothingWaits(t *testing.T) {
	st, now, ctx := testApp(t).st, time.Now(), context.Background()
	fireWAN(teamsNotifier(st, ""))
	if s := shownAs(st); s != sentFailed {
		t.Fatalf("shown as %q", s)
	}
	ts := newTeams(t, 200)
	teamsNotifier(st, ts.URL).deliverDue(ctx, now)
	if ts.attempts() != 0 {
		t.Fatal("an alert from before the webhook was set up was sent")
	}
}
