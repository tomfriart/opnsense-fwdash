package main

// Delivery of notifications. Fire stores a notification together with a job for every
// channel (channels.go) in the outbox table and returns at once; Run sends the jobs. A
// job stays until its channel has taken the message, so an outage or a restart loses
// nothing, and a channel that is down does not make the others repeat themselves.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"sync"
	"time"
)

const outboxSchema = `
CREATE TABLE IF NOT EXISTS outbox(notif INTEGER, channel TEXT, title TEXT, body TEXT, urgent INTEGER, created INTEGER, due INTEGER, tries INTEGER,
 done TEXT NOT NULL DEFAULT '', PRIMARY KEY(notif, channel));
`

// how the page shows the delivery of a notification
const (
	sentQueued   = "sending"
	sentRetrying = "not sent yet, trying again"
	sentFailed   = "not sent"
)

const (
	outboxPeriod = 10 * time.Second // how often Run looks for work, besides new notifications
	giveUpAfter  = 24 * time.Hour
	lateSingles  = 3  // more late messages than this go out as one
	lateMax      = 40 // notifications in one message
)

// retryAfter is the wait after the 1st, 2nd, … failure; the last one for all that follow.
var retryAfter = []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute}

type outJob struct {
	id, created int64 // of the notification
	channel     string
	title, body string
	urgent      bool
	tries       int
}

// ---------- the table ----------

// QueueNotification stores a notification and the jobs to send it, one per channel, with
// the buttons it gets where they work.
func (s *Store) QueueNotification(n Notification, urgent bool, to []string, acts ...Act) (id int64, err error) {
	err = s.inTx(func(tx *sql.Tx) error {
		r, err := tx.Exec(`INSERT INTO notifications VALUES(?,?,?,?,?)`, n.TS, n.Kind, n.Title, n.Body, n.Sent)
		if err != nil {
			return err
		}
		if id, err = r.LastInsertId(); err != nil {
			return err
		}
		for _, ch := range to {
			// due 0: at once, also when the clock was just set back
			if _, err := tx.Exec(`INSERT OR REPLACE INTO outbox VALUES(?,?,?,?,?,?,0,0,'')`, id, ch, n.Title, n.Body, urgent, n.TS); err != nil {
				return err
			}
		}
		return addActs(tx, id, n.TS, acts)
	})
	return id, err
}

// outboxDue gives the jobs of a channel to send now, oldest first. As soon as one is due,
// all that failed before come along: they wait for the same thing.
func (s *Store) outboxDue(ch string, now time.Time, onlyUrgent bool) ([]outJob, error) {
	rows, err := s.db.Query(`SELECT notif, created, title, body, urgent, tries FROM outbox
		WHERE channel=?3 AND done='' AND (urgent OR NOT ?1) AND (due<=?2 OR tries>0)
		AND EXISTS (SELECT 1 FROM outbox WHERE channel=?3 AND done='' AND (urgent OR NOT ?1) AND due<=?2)
		ORDER BY notif`, onlyUrgent, now.UnixMilli(), ch)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []outJob
	for rows.Next() {
		j := outJob{channel: ch}
		if err := rows.Scan(&j.id, &j.created, &j.title, &j.body, &j.urgent, &j.tries); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// how a job ended
const (
	doneSent   = "sent"
	doneFailed = "failed"
)

// outboxSet notes how an attempt went: with a next time the job stays, without one it has
// ended. When the last channel of a notification has ended, its jobs are removed. The
// number of a deleted notification can be used again: hence "created".
func (s *Store) outboxSet(j outJob, done string, next time.Time) error {
	return s.inTx(func(tx *sql.Tx) error {
		var err error
		if done != "" {
			_, err = tx.Exec(`UPDATE outbox SET done=? WHERE notif=? AND channel=? AND created=?`, done, j.id, j.channel, j.created)
		} else {
			_, err = tx.Exec(`UPDATE outbox SET due=?, tries=tries+1 WHERE notif=? AND channel=? AND created=?`, next.UnixMilli(), j.id, j.channel, j.created)
		}
		if err != nil {
			return err
		}
		rows, err := tx.Query(`SELECT channel, done, tries FROM outbox WHERE notif=? AND created=?`, j.id, j.created)
		if err != nil {
			return err
		}
		state, order, tried := map[string][]string{}, map[string]string{}, false
		for rows.Next() {
			var ch, d string
			var tries int
			if err := rows.Scan(&ch, &d, &tries); err != nil {
				rows.Close()
				return err
			}
			order[ch] = d
			tried = tried || tries > 0 || d != ""
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(order) == 0 {
			return nil // deleted meanwhile
		}
		for _, c := range channels { // always in the same order
			if d, ok := order[c.name]; ok {
				state[d] = append(state[d], c.name)
			}
		}
		text := sentQueued
		if tried {
			text = sentText(state[doneSent], state[""], state[doneFailed])
		}
		if len(state[""]) == 0 {
			for _, t := range []string{"outbox", "outbox_acts"} {
				if _, err := tx.Exec(`DELETE FROM `+t+` WHERE notif=? AND created=?`, j.id, j.created); err != nil {
					return err
				}
			}
		}
		_, err = tx.Exec(`UPDATE notifications SET sent=? WHERE rowid=? AND ts=?`, text, j.id, j.created)
		return err
	})
}

func (s *Store) inTx(fn func(*sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// ---------- the worker ----------

// Run delivers notifications until ctx ends; what is left goes out after the next start.
func (n *Notifier) Run(ctx context.Context) {
	tick := time.NewTicker(outboxPeriod)
	defer tick.Stop()
	for {
		n.deliverDue(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-n.wake:
		case <-tick.C:
		}
	}
}

type outKey struct {
	channel string
	id      int64
}

// deliverDue makes one round: it sends everything that is due, to all channels at the
// same time. Only Run calls it.
func (n *Notifier) deliverDue(ctx context.Context, now time.Time) {
	var wg sync.WaitGroup
	for _, c := range channels {
		wg.Go(func() { n.deliverTo(ctx, c.name, now) })
	}
	wg.Wait()
}

func (n *Notifier) deliverTo(ctx context.Context, ch string, now time.Time) {
	cfg := n.Settings()
	jobs, err := n.st.outboxDue(ch, now, inQuiet(cfg, now))
	if err != nil {
		log.Printf("notifications: %v", err)
		return
	}
	if len(jobs) == 0 {
		return
	}
	on := slices.Contains(channelsOf(cfg), ch)
	var late, fresh []outJob
	for _, j := range jobs {
		took, _ := n.taken.Load(outKey{ch, j.id})
		switch {
		case took == j.created: // sent before, but the database could not note it
			n.settle(j, doneSent)
		case !on: // the channel was removed meanwhile
			n.settle(j, doneFailed)
		case j.tries > 0:
			late = append(late, j)
		default:
			fresh = append(fresh, j)
		}
	}
	var parts [][]outJob
	size := 1
	if len(late) > lateSingles {
		size = lateMax
	}
	for len(late) > 0 {
		k := min(size, len(late))
		parts, late = append(parts, late[:k]), late[k:]
	}
	for _, j := range fresh {
		parts = append(parts, []outJob{j})
	}
	for i, part := range parts {
		title, body, urgent := message(part)
		to := cfg
		if ch == "ntfy" && len(part) == 1 { // several late ones in one message have no buttons
			to.buttons = n.buttons(cfg, n.st.actsOf(part[0]))
		}
		err := send(ctx, to, ch, title, body, urgent)
		if err == nil {
			for _, j := range part {
				n.taken.Store(outKey{ch, j.id}, j.created)
				n.settle(j, doneSent)
			}
			continue
		}
		if ctx.Err() != nil { // fwdash stops: this was not a failure
			return
		}
		log.Printf("%s: %v", ch, err)
		if errors.Is(err, errRefused) { // about this message, perhaps: the others get their chance
			n.postpone(part, now)
			continue
		}
		for _, rest := range parts[i:] {
			n.postpone(rest, now)
		}
		return
	}
}

// settle ends a job.
func (n *Notifier) settle(j outJob, done string) {
	if err := n.st.outboxSet(j, done, time.Time{}); err != nil {
		log.Printf("notifications: %v", err)
		return
	}
	n.taken.Delete(outKey{j.channel, j.id})
}

// postpone plans the next attempt, or gives up on what is over a day old.
func (n *Notifier) postpone(jobs []outJob, now time.Time) {
	for _, j := range jobs {
		if now.Sub(time.UnixMilli(j.created)) > giveUpAfter {
			log.Printf("notifications: gave up on %q for %s after a day", headerSafe(j.title), j.channel)
			n.settle(j, doneFailed)
			continue
		}
		if err := n.st.outboxSet(j, "", now.Add(retryAfter[min(j.tries, len(retryAfter)-1)])); err != nil {
			log.Printf("notifications: %v", err)
		}
	}
}

// message is the text for one notification, or for several late ones: a line for each.
// A late one tells when it happened.
func message(jobs []outJob) (title, body string, urgent bool) {
	const when = "2 Jan 15:04"
	if j := jobs[0]; len(jobs) == 1 {
		if j.tries > 0 {
			j.body += "\n\nSent late: this is from " + time.UnixMilli(j.created).Format(when) + "."
		}
		return j.title, j.body, j.urgent
	}
	lines := []string{jobs[0].channel + " could not be reached when these happened. The full text is in fwdash."}
	for _, j := range jobs {
		first, _, _ := strings.Cut(j.body, "\n")
		l := []rune(time.UnixMilli(j.created).Format(when) + " · " + j.title + " · " + first)
		if len(l) > 300 {
			l = append(l[:300], '…')
		}
		lines = append(lines, string(l))
		urgent = urgent || j.urgent
	}
	return fmt.Sprintf("%d late notifications", len(jobs)), strings.Join(lines, "\n"), urgent
}
