package main

// Long history: the raw tables keep RETENTION_DAYS (7) of detail (high and
// medium alerts stay longer, see purgeAlerts); these
// rollups keep hourly and daily totals for 400 days, for every period past a
// few hours (rawSpan). They are rebuilt for the last hours every 10 minutes, so the
// current hour is always included.

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

const longSchema = `
CREATE TABLE IF NOT EXISTS fw_h(ts INTEGER, action TEXT, cc TEXT, rule TEXT, n INTEGER);
CREATE INDEX IF NOT EXISTS fw_h_ts ON fw_h(ts);
CREATE TABLE IF NOT EXISTS alerts_h(ts INTEGER, sid INTEGER, sev TEXT, n INTEGER);
CREATE INDEX IF NOT EXISTS alerts_h_ts ON alerts_h(ts);
CREATE TABLE IF NOT EXISTS traffic_h(ts INTEGER, iface TEXT, bin INTEGER, bout INTEGER);
CREATE INDEX IF NOT EXISTS traffic_h_ts ON traffic_h(ts);
CREATE TABLE IF NOT EXISTS clients_h(ts INTEGER, ip TEXT, down INTEGER, up INTEGER);
CREATE INDEX IF NOT EXISTS clients_h_ts ON clients_h(ts);
CREATE TABLE IF NOT EXISTS countries_h(ts INTEGER, cc TEXT, bytes INTEGER);
CREATE INDEX IF NOT EXISTS countries_h_ts ON countries_h(ts);
CREATE TABLE IF NOT EXISTS fw_src_d(day INTEGER, remote TEXT, cc TEXT, n INTEGER);
CREATE INDEX IF NOT EXISTS fw_src_d_day ON fw_src_d(day);
CREATE TABLE IF NOT EXISTS fw_port_d(day INTEGER, dport INTEGER, proto TEXT, n INTEGER);
CREATE INDEX IF NOT EXISTS fw_port_d_day ON fw_port_d(day);
CREATE TABLE IF NOT EXISTS fw_src_h(ts INTEGER, kind TEXT, ip TEXT, cc TEXT, n INTEGER);
CREATE INDEX IF NOT EXISTS fw_src_h_ts ON fw_src_h(ts);
CREATE TABLE IF NOT EXISTS fw_port_h(ts INTEGER, dport INTEGER, proto TEXT, n INTEGER);
CREATE INDEX IF NOT EXISTS fw_port_h_ts ON fw_port_h(ts);
`

const (
	longKeep    = 400 * 24 * time.Hour
	hourMS      = int64(3600 * 1000)
	topSrcDay   = 1000 // blocked addresses kept per day
	topPortsDay = 300  // blocked ports kept per day

	topSrcHour   = 500 // blocked addresses kept per hour, for as long as the log
	topPortsHour = 200
)

// dayStart is local midnight of the day holding ts (ms), as ms.
func dayStart(ts int64) int64 {
	t := time.UnixMilli(ts)
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location()).UnixMilli()
}

// nextDay is local midnight after the day holding ts (DST-safe).
func nextDay(ts int64) int64 {
	t := time.UnixMilli(dayStart(ts))
	return t.AddDate(0, 0, 1).UnixMilli()
}

// isLongRange tells whether a range is served from the rollups.
func isLongRange(r string) bool { return r == "30d" || r == "1y" }

// RollupLoop keeps the rollups current.
func (s *Store) RollupLoop(ctx context.Context) {
	for {
		s.rollup(time.Now())
		wait := 10 * time.Minute
		if from := s.longFrom(ctx); from == 0 || time.Since(time.UnixMilli(from)) < 2*time.Hour {
			wait = time.Minute // just installed: the longer periods fill as you look
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// rollup rebuilds the rollups from the last full hour it did (all of the raw
// tables the first time), one day per transaction so the log writer is never
// kept waiting long.
func (s *Store) rollup(now time.Time) {
	done, _ := strconv.ParseInt(s.Setting("rolledUntil"), 10, 64)
	var from int64
	if done > 0 {
		from = (done/hourMS - 1) * hourMS // redo the last full hour too: late rows
	} else {
		var oldest sql.NullInt64
		s.db.QueryRow(`SELECT MIN(t) FROM (SELECT MIN(ts) t FROM traffic UNION ALL SELECT MIN(ts) FROM fw)`).Scan(&oldest)
		if !oldest.Valid {
			s.SetSetting("rolledUntil", strconv.FormatInt(now.UnixMilli(), 10))
			return
		}
		from = (oldest.Int64 / hourMS) * hourMS
	}
	if err := s.fillHours(now); err != nil {
		log.Printf("rollup: %v", err)
		return
	}
	end := now.UnixMilli()
	for chunk := from; chunk <= end; {
		to := nextDay(chunk)
		if err := s.rollupSpan(chunk, to); err != nil {
			log.Printf("rollup: %v", err)
			return
		}
		chunk = to
	}
	s.SetSetting("rolledUntil", strconv.FormatInt(end, 10))
}

// rollupSpan redoes the hourly totals in [from, to) and the daily lists of
// the day holding from.
func (s *Store) rollupSpan(from, to int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	steps := []struct{ del, ins string }{
		{`DELETE FROM fw_h WHERE ts>=? AND ts<?`, `INSERT INTO fw_h SELECT (ts/3600000)*3600000 h, action, cc, rule, COUNT(*) FROM fw WHERE ts>=? AND ts<? GROUP BY h, action, cc, rule`},
		{`DELETE FROM alerts_h WHERE ts>=? AND ts<?`, `INSERT INTO alerts_h SELECT (ts/3600000)*3600000 h, sid, sev, COUNT(*) FROM alerts WHERE ts>=? AND ts<? GROUP BY h, sid, sev`},
		{`DELETE FROM traffic_h WHERE ts>=? AND ts<?`, `INSERT INTO traffic_h SELECT (ts/3600000)*3600000 h, iface, SUM(bin), SUM(bout) FROM traffic WHERE ts>=? AND ts<? GROUP BY h, iface`},
		{`DELETE FROM clients_h WHERE ts>=? AND ts<?`, `INSERT INTO clients_h(ts, ip, down, up, ndown, nup) SELECT (ts/3600000)*3600000 h, ip, SUM(down), SUM(up), SUM(ndown), SUM(nup) FROM clients WHERE ts>=? AND ts<? GROUP BY h, ip`},
		{`DELETE FROM countries_h WHERE ts>=? AND ts<?`, `INSERT INTO countries_h SELECT (ts/3600000)*3600000 h, cc, SUM(bytes) FROM countries WHERE ts>=? AND ts<? GROUP BY h, cc`},
	}
	for _, st := range steps {
		if _, err := tx.Exec(st.del, from, to); err != nil {
			return err
		}
		if _, err := tx.Exec(st.ins, from, to); err != nil {
			return err
		}
	}
	if err := rollupHours(tx, from, to); err != nil {
		return err
	}
	if err := rollupDay(tx, dayStart(from)); err != nil {
		return err
	}
	return tx.Commit()
}

// rollupHours rebuilds the lists of blocked addresses and ports of every hour
// in [from, to). Only the busiest are kept: port scans touch thousands of
// ports and addresses. kind "src" is the sender as logged, "out" the address
// on the internet, whichever side it is.
func rollupHours(tx *sql.Tx, from, to int64) error {
	// writing first takes the lock: a transaction that starts by reading is
	// refused when the log writer comes in between
	for _, t := range []string{"fw_src_h", "fw_port_h"} {
		if _, err := tx.Exec(`DELETE FROM `+t+` WHERE ts>=? AND ts<?`, from, to); err != nil {
			return err
		}
	}
	type addr struct {
		hour     int64
		kind, ip string
	}
	n, cc := map[addr]int64{}, map[addr]string{}
	rows, err := tx.Query(`SELECT (ts/3600000)*3600000 h, src, dst, MAX(cc), COUNT(*) FROM fw WHERE ts>=? AND ts<? AND action='block' GROUP BY h, src, dst`, from, to)
	if err != nil {
		return err
	}
	for rows.Next() {
		var h, k int64
		var src, dst, c string
		if rows.Scan(&h, &src, &dst, &c, &k) != nil {
			continue
		}
		s := addr{h, "src", src}
		n[s] += k
		cc[s] = max(cc[s], c)
		if c != "" && c != "LAN" {
			o := addr{h, "out", src}
			if ip := net.ParseIP(src); ip == nil || isPrivate(ip) {
				o.ip = dst
			}
			n[o] += k
			cc[o] = c
		}
	}
	rows.Close()
	type port struct {
		hour  int64
		port  int
		proto string
	}
	ports := map[port]int64{}
	if rows, err = tx.Query(`SELECT (ts/3600000)*3600000 h, dport, proto, COUNT(*) FROM fw WHERE ts>=? AND ts<? AND action='block' AND dport>0 GROUP BY h, dport, proto`, from, to); err != nil {
		return err
	}
	for rows.Next() {
		var p port
		var k int64
		if rows.Scan(&p.hour, &p.port, &p.proto, &k) == nil {
			ports[p] = k
		}
	}
	rows.Close()
	addrs := busiest(n, func(k addr) string { return fmt.Sprint(k.hour, k.kind) }, func(k addr) string { return k.ip }, topSrcHour)
	for _, k := range addrs {
		if _, err := tx.Exec(`INSERT INTO fw_src_h VALUES(?,?,?,?,?)`, k.hour, k.kind, k.ip, cc[k], n[k]); err != nil {
			return err
		}
	}
	for _, k := range busiest(ports, func(k port) string { return fmt.Sprint(k.hour) }, func(k port) string { return fmt.Sprint(k.port, k.proto) }, topPortsHour) {
		if _, err := tx.Exec(`INSERT INTO fw_port_h VALUES(?,?,?,?)`, k.hour, k.port, k.proto, ports[k]); err != nil {
			return err
		}
	}
	return nil
}

// busiest gives the keys with the highest counts, at most limit per group.
func busiest[K comparable](n map[K]int64, group, name func(K) string, limit int) []K {
	keys := make([]K, 0, len(n))
	for k := range n {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if n[keys[i]] != n[keys[j]] {
			return n[keys[i]] > n[keys[j]]
		}
		return name(keys[i]) < name(keys[j])
	})
	out, used := keys[:0], map[string]int{}
	for _, k := range keys {
		if g := group(k); used[g] < limit {
			used[g]++
			out = append(out, k)
		}
	}
	return out
}

// rollupDay adds the lists per hour of one day (local midnight, ms) up.
func rollupDay(tx *sql.Tx, day int64) error {
	end := nextDay(day)
	for _, q := range []string{
		`DELETE FROM fw_src_d WHERE day=?1`,
		`DELETE FROM fw_port_d WHERE day=?1`,
		fmt.Sprintf(`INSERT INTO fw_src_d SELECT ?1, ip, MAX(cc), SUM(n) t FROM fw_src_h WHERE ts>=?1 AND ts<?2 AND kind='out' GROUP BY ip ORDER BY t DESC, ip LIMIT %d`, topSrcDay),
		fmt.Sprintf(`INSERT INTO fw_port_d SELECT ?1, dport, proto, SUM(n) t FROM fw_port_h WHERE ts>=?1 AND ts<?2 GROUP BY dport, proto ORDER BY t DESC, dport LIMIT %d`, topPortsDay),
	} {
		args := []any{day}
		if strings.Contains(q, "?2") {
			args = append(args, end)
		}
		if _, err := tx.Exec(q, args...); err != nil {
			return err
		}
	}
	return nil
}

// fillHours makes the lists per hour of the whole log once, for a database
// from before they existed.
func (s *Store) fillHours(now time.Time) error {
	if s.Setting("hourLists") != "" {
		return nil
	}
	var oldest sql.NullInt64
	s.db.QueryRow(`SELECT MIN(ts) FROM fw`).Scan(&oldest)
	if oldest.Valid {
		for from := (oldest.Int64 / hourMS) * hourMS; from <= now.UnixMilli(); from += 6 * hourMS { // short transactions: the log writer waits for them
			tx, err := s.db.Begin()
			if err != nil {
				return err
			}
			if err := rollupHours(tx, from, from+6*hourMS); err != nil {
				tx.Rollback()
				return err
			}
			if err := tx.Commit(); err != nil {
				return err
			}
		}
	}
	return s.SetSetting("hourLists", "1")
}

// lists names the lists of blocked addresses and ports to use from a moment on:
// per hour while the log is kept, per day before that. They have the columns
// ts, ip, cc, n and ts, dport, proto, n; kind is "src" or "out".
func (s *Store) lists(from int64, kind string) (addrs, ports string, start int64) {
	if from >= time.Now().Add(-s.retention-time.Hour).UnixMilli() {
		return `(SELECT ts, ip, cc, n FROM fw_src_h WHERE kind='` + kind + `')`, `fw_port_h`, from / hourMS * hourMS
	}
	return `(SELECT day AS ts, remote AS ip, cc, n FROM fw_src_d)`, `(SELECT day AS ts, dport, proto, n FROM fw_port_d)`, dayStart(from)
}

func (s *Store) purgeLong() {
	cut := time.Now().Add(-longKeep).UnixMilli()
	for _, t := range []string{"fw_h", "alerts_h", "traffic_h", "clients_h", "countries_h"} {
		s.db.Exec(`DELETE FROM `+t+` WHERE ts < ?`, cut)
	}
	s.db.Exec(`DELETE FROM fw_src_d WHERE day < ?`, cut)
	hours := time.Now().Add(-s.retention - 26*time.Hour).UnixMilli() // a day more than the log: a day's list needs all its hours
	s.db.Exec(`DELETE FROM fw_src_h WHERE ts < ?`, hours)
	s.db.Exec(`DELETE FROM fw_port_h WHERE ts < ?`, hours)
	s.db.Exec(`DELETE FROM fw_port_d WHERE day < ?`, cut)
}

// rolledUntil is up to which minute the totals per hour are complete.
func (s *Store) rolledUntil(now time.Time) int64 {
	done, _ := strconv.ParseInt(s.Setting("rolledUntil"), 10, 64)
	if done == 0 || done > now.UnixMilli() {
		done = now.UnixMilli()
	}
	return done / 60000 * 60000
}

// longFrom gives the oldest moment the rollups hold, for the page note.
func (s *Store) longFrom(ctx context.Context) int64 {
	var t sql.NullInt64
	s.db.QueryRowContext(ctx, `SELECT MIN(ts) FROM traffic_h`).Scan(&t)
	return t.Int64
}
