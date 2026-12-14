package main

// Long history: the raw tables keep RETENTION_DAYS (7) of detail; these
// rollups keep hourly and daily totals for 400 days, for the 30 d and 1 y
// views. They are rebuilt for the last hours every 10 minutes, so the
// current hour is always included.

import (
	"context"
	"database/sql"
	"log"
	"net"
	"sort"
	"strconv"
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
`

const (
	longKeep    = 400 * 24 * time.Hour
	hourMS      = int64(3600 * 1000)
	topSrcDay   = 1000 // blocked addresses kept per day
	topPortsDay = 300  // blocked ports kept per day
)

// dayStart is local midnight of the day holding ts (ms), as ms.
func dayStart(ts int64) int64 {
	t := time.UnixMilli(ts)
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location()).UnixMilli()
}

// isLongRange tells whether a range is served from the rollups.
func isLongRange(r string) bool { return r == "30d" || r == "1y" }

// RollupLoop keeps the rollups current.
func (s *Store) RollupLoop(ctx context.Context) {
	s.rollup(time.Now())
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.rollup(time.Now())
		}
	}
}

func (s *Store) rollup(now time.Time) {
	done, _ := strconv.ParseInt(s.Setting("rolledUntil"), 10, 64)
	from := int64(0)
	if done > 0 {
		from = (done/hourMS - 1) * hourMS // redo the last full hour too: late rows
	}
	day := dayStart(from)
	if from == 0 {
		day = 0
	}
	tx, err := s.db.Begin()
	if err != nil {
		log.Printf("rollup: %v", err)
		return
	}
	defer tx.Rollback()
	steps := []struct{ del, ins string }{
		{`DELETE FROM fw_h WHERE ts>=?`, `INSERT INTO fw_h SELECT (ts/3600000)*3600000 h, action, cc, rule, COUNT(*) FROM fw WHERE ts>=? GROUP BY h, action, cc, rule`},
		{`DELETE FROM alerts_h WHERE ts>=?`, `INSERT INTO alerts_h SELECT (ts/3600000)*3600000 h, sid, sev, COUNT(*) FROM alerts WHERE ts>=? GROUP BY h, sid, sev`},
		{`DELETE FROM traffic_h WHERE ts>=?`, `INSERT INTO traffic_h SELECT (ts/3600000)*3600000 h, iface, SUM(bin), SUM(bout) FROM traffic WHERE ts>=? GROUP BY h, iface`},
		{`DELETE FROM clients_h WHERE ts>=?`, `INSERT INTO clients_h(ts, ip, down, up, ndown, nup) SELECT (ts/3600000)*3600000 h, ip, SUM(down), SUM(up), SUM(ndown), SUM(nup) FROM clients WHERE ts>=? GROUP BY h, ip`},
		{`DELETE FROM countries_h WHERE ts>=?`, `INSERT INTO countries_h SELECT (ts/3600000)*3600000 h, cc, SUM(bytes) FROM countries WHERE ts>=? GROUP BY h, cc`},
	}
	for _, st := range steps {
		if _, err := tx.Exec(st.del, from); err != nil {
			log.Printf("rollup: %v", err)
			return
		}
		if _, err := tx.Exec(st.ins, from); err != nil {
			log.Printf("rollup: %v", err)
			return
		}
	}
	if err := rollupDays(tx, day); err != nil {
		log.Printf("rollup days: %v", err)
		return
	}
	if err := tx.Commit(); err != nil {
		log.Printf("rollup: %v", err)
		return
	}
	s.SetSetting("rolledUntil", strconv.FormatInt(now.UnixMilli(), 10))
}

// rollupDays rebuilds the per-day lists of blocked addresses and ports from
// day (local midnight, ms) on. Only the busiest are kept: port scans touch
// thousands of ports and addresses a day.
func rollupDays(tx *sql.Tx, day int64) error {
	type key struct {
		day    int64
		remote string
	}
	n := map[key]int64{}
	cc := map[key]string{}
	rows, err := tx.Query(`SELECT ts, src, dst, cc FROM fw WHERE ts>=? AND action='block' AND cc<>'' AND cc<>'LAN'`, day)
	if err != nil {
		return err
	}
	type pk struct {
		day   int64
		port  int
		proto string
	}
	for rows.Next() {
		var ts int64
		var src, dst, c string
		if rows.Scan(&ts, &src, &dst, &c) != nil {
			continue
		}
		remote := src
		if ip := net.ParseIP(src); ip == nil || isPrivate(ip) {
			remote = dst
		}
		k := key{dayStart(ts), remote}
		n[k]++
		cc[k] = c
	}
	rows.Close()
	ports := map[pk]int64{}
	prow, err := tx.Query(`SELECT ts, dport, proto FROM fw WHERE ts>=? AND action='block' AND dport>0`, day)
	if err != nil {
		return err
	}
	for prow.Next() {
		var ts int64
		var p int
		var proto string
		if prow.Scan(&ts, &p, &proto) == nil {
			ports[pk{dayStart(ts), p, proto}]++
		}
	}
	prow.Close()
	if _, err := tx.Exec(`DELETE FROM fw_src_d WHERE day>=?`, day); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM fw_port_d WHERE day>=?`, day); err != nil {
		return err
	}
	byDay := map[int64][]key{}
	for k := range n {
		byDay[k.day] = append(byDay[k.day], k)
	}
	for _, ks := range byDay {
		sort.Slice(ks, func(i, j int) bool { return n[ks[i]] > n[ks[j]] })
		if len(ks) > topSrcDay {
			ks = ks[:topSrcDay]
		}
		for _, k := range ks {
			if _, err := tx.Exec(`INSERT INTO fw_src_d VALUES(?,?,?,?)`, k.day, k.remote, cc[k], n[k]); err != nil {
				return err
			}
		}
	}
	pDay := map[int64][]pk{}
	for k := range ports {
		pDay[k.day] = append(pDay[k.day], k)
	}
	for _, ks := range pDay {
		sort.Slice(ks, func(i, j int) bool { return ports[ks[i]] > ports[ks[j]] })
		if len(ks) > topPortsDay {
			ks = ks[:topPortsDay]
		}
		for _, k := range ks {
			if _, err := tx.Exec(`INSERT INTO fw_port_d VALUES(?,?,?,?)`, k.day, k.port, k.proto, ports[k]); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Store) purgeLong() {
	cut := time.Now().Add(-longKeep).UnixMilli()
	for _, t := range []string{"fw_h", "alerts_h", "traffic_h", "clients_h", "countries_h"} {
		s.db.Exec(`DELETE FROM `+t+` WHERE ts < ?`, cut)
	}
	s.db.Exec(`DELETE FROM fw_src_d WHERE day < ?`, cut)
	s.db.Exec(`DELETE FROM fw_port_d WHERE day < ?`, cut)
}

// longFrom gives the oldest moment the rollups hold, for the page note.
func (s *Store) longFrom(ctx context.Context) int64 {
	var t sql.NullInt64
	s.db.QueryRowContext(ctx, `SELECT MIN(ts) FROM traffic_h`).Scan(&t)
	return t.Int64
}
