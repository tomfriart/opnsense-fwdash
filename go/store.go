package main

import (
	"context"
	"database/sql"
	"log"
	"path/filepath"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"
)

// Store keeps history in SQLite (WAL mode, a few connections).
type Store struct {
	db        *sql.DB
	fwCh      chan FwEvent
	retention time.Duration
	notifKeep atomic.Int64 // days to keep notifications
}

const schema = `
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
CREATE TABLE IF NOT EXISTS fw(ts INTEGER, action TEXT, iface TEXT, dir TEXT, proto TEXT, src TEXT, sport INTEGER, dst TEXT, dport INTEGER, rule TEXT, cc TEXT);
CREATE INDEX IF NOT EXISTS fw_ts ON fw(ts);
CREATE INDEX IF NOT EXISTS fw_src ON fw(src, ts);
CREATE INDEX IF NOT EXISTS fw_dst ON fw(dst, ts);
CREATE TABLE IF NOT EXISTS alerts(ts INTEGER, k TEXT UNIQUE, sid INTEGER, sig TEXT, sev TEXT, class TEXT, proto TEXT, src TEXT, sport INTEGER, dst TEXT, dport INTEGER, cc TEXT, action TEXT, iface TEXT, real_src TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS alerts_ts ON alerts(ts);
CREATE INDEX IF NOT EXISTS alerts_src ON alerts(src, ts);
CREATE TABLE IF NOT EXISTS traffic(ts INTEGER, iface TEXT, bin INTEGER, bout INTEGER);
CREATE INDEX IF NOT EXISTS traffic_ts ON traffic(ts);
CREATE TABLE IF NOT EXISTS clients(ts INTEGER, ip TEXT, down INTEGER, up INTEGER);
CREATE INDEX IF NOT EXISTS clients_ts ON clients(ts);
CREATE TABLE IF NOT EXISTS countries(ts INTEGER, cc TEXT, bytes INTEGER);
CREATE INDEX IF NOT EXISTS countries_ts ON countries(ts);
CREATE TABLE IF NOT EXISTS devices(mac TEXT PRIMARY KEY, first_seen INTEGER, last_seen INTEGER, ip TEXT, hostname TEXT, vendor TEXT, iface TEXT);
CREATE TABLE IF NOT EXISTS notifications(ts INTEGER, kind TEXT, title TEXT, body TEXT, sent TEXT);
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS peers(ts INTEGER, client TEXT, remote TEXT, cc TEXT, bytes INTEGER);
CREATE INDEX IF NOT EXISTS peers_client ON peers(client, ts);
CREATE INDEX IF NOT EXISTS peers_ts ON peers(ts);
CREATE TABLE IF NOT EXISTS client_cc(ip TEXT, cc TEXT, first_seen INTEGER, PRIMARY KEY(ip, cc));
CREATE TABLE IF NOT EXISTS gw(ts INTEGER, name TEXT, delay REAL, loss REAL, down INTEGER);
CREATE INDEX IF NOT EXISTS gw_ts ON gw(ts);
CREATE TABLE IF NOT EXISTS client_daily(day TEXT, ip TEXT, down INTEGER, up INTEGER, PRIMARY KEY(day, ip));
`

func OpenStore(path string, retention time.Duration) (*Store, error) {
	// WAL lets readers work beside the writer; busy_timeout makes writers wait their turn
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	if _, err := db.Exec(schema); err != nil {
		return nil, err
	}
	// databases from before Dec 2026 lack alerts.real_src: keep a copy, then add it
	has, err := hasColumn(db, "alerts", "real_src")
	if err != nil {
		return nil, err
	}
	if !has {
		if f, err := backupTo(db, filepath.Join(filepath.Dir(path), "backups"), "fwdash-before-upgrade-"+time.Now().Format("2006-01-02-150405")+".db"); err != nil {
			log.Printf("copy before the upgrade failed: %v", err)
		} else {
			log.Printf("copy before the upgrade: %s", f)
		}
		if _, err := db.Exec(`ALTER TABLE alerts ADD COLUMN real_src TEXT NOT NULL DEFAULT ''`); err != nil {
			return nil, err
		}
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS alerts_real ON alerts(real_src, ts)`); err != nil {
		return nil, err
	}
	if _, err := db.Exec(longSchema + dnsSchema + behaviourSchema + highSchema + snapSchema + outboxSchema + actsSchema + reputationSchema + changeLogSchema); err != nil {
		return nil, err
	}
	// per device and minute, the part that went to the internet (older rows: NULL)
	for _, t := range []string{"clients", "clients_h"} {
		for _, c := range []string{"ndown", "nup"} {
			if err := addColumn(db, t, c, "INTEGER"); err != nil {
				return nil, err
			}
		}
	}
	s := &Store{db: db, fwCh: make(chan FwEvent, 20000), retention: retention}
	s.backfillDaily()
	s.notifKeep.Store(7)
	return s, nil
}

// AddFw queues a firewall event; never blocks the live path.
func (s *Store) AddFw(e FwEvent) {
	select {
	case s.fwCh <- e:
	default:
	}
}

// Run batches firewall events and purges old rows.
func (s *Store) Run(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	purge := time.NewTicker(time.Hour)
	defer tick.Stop()
	defer purge.Stop()
	var batch []FwEvent
	flush := func() {
		if len(batch) == 0 {
			return
		}
		tx, err := s.db.Begin()
		if err != nil {
			log.Printf("store: %v", err)
			return
		}
		st, err := tx.Prepare(`INSERT INTO fw VALUES(?,?,?,?,?,?,?,?,?,?,?)`)
		if err != nil {
			tx.Rollback()
			log.Printf("store: %v", err)
			return
		}
		for _, e := range batch {
			st.Exec(e.TS, e.Action, e.Iface, e.Dir, e.Proto, e.Src, e.Sport, e.Dst, e.Dport, e.Rule, e.CC)
		}
		st.Close()
		if err := tx.Commit(); err != nil {
			log.Printf("store: %v", err)
		}
		batch = batch[:0]
	}
	s.purge()
	for {
		select {
		case <-ctx.Done():
			flush()
			return
		case e := <-s.fwCh:
			batch = append(batch, e)
			if len(batch) >= 2000 {
				flush()
			}
		case <-tick.C:
			flush()
		case <-purge.C:
			s.purge()
		}
	}
}

func (s *Store) purge() {
	cut := time.Now().Add(-s.retention).UnixMilli()
	s.purgeLong()
	s.purgeHidden()
	s.purgeAlerts(time.Now(), oldAlerts)
	for _, t := range []string{"fw", "traffic", "clients", "countries", "peers", "gw"} {
		if _, err := s.db.Exec(`DELETE FROM `+t+` WHERE ts < ?`, cut); err != nil {
			log.Printf("store purge %s: %v", t, err)
		}
	}
	// monthly totals are kept for 13 months
	s.db.Exec(`DELETE FROM client_daily WHERE day < ?`, time.Now().AddDate(0, -13, 0).Format("2006-01-02"))
	keep := time.Duration(s.notifKeep.Load()) * 24 * time.Hour
	if _, err := s.db.Exec(`DELETE FROM notifications WHERE ts < ?`, time.Now().Add(-keep).UnixMilli()); err != nil {
		log.Printf("store purge notifications: %v", err)
	}
}

// oldAlerts is how many high, and as many medium, alerts are kept past the log.
const oldAlerts = 20000

// purgeAlerts deletes low alerts with the log. High and medium ones are few and
// are what you look back for: they stay as long as the totals per hour, but past
// the log only the newest keep of each, so an attack can't fill the disk.
func (s *Store) purgeAlerts(now time.Time, keep int) {
	cut := now.Add(-s.retention).UnixMilli()
	del := func(where string, args ...any) {
		if _, err := s.db.Exec(`DELETE FROM alerts WHERE `+where, args...); err != nil {
			log.Printf("store purge alerts: %v", err)
		}
	}
	del(`ts < ? AND sev NOT IN ('High','Med')`, cut)
	del(`ts < ?`, now.Add(-longKeep).UnixMilli())
	for _, sev := range []string{"High", "Med"} {
		del(`sev = ? AND ts < (SELECT ts FROM alerts WHERE sev = ? AND ts < ? ORDER BY ts DESC LIMIT 1 OFFSET ?)`, sev, sev, cut, keep-1)
	}
}

// SetNotifKeep changes how long notifications are kept and purges right away.
func (s *Store) SetNotifKeep(days int) {
	if s.notifKeep.Swap(int64(days)) > int64(days) {
		s.db.Exec(`DELETE FROM notifications WHERE ts < ?`, time.Now().Add(-time.Duration(days)*24*time.Hour).UnixMilli())
	}
}

func (s *Store) AddAlert(a Alert) bool {
	r, err := s.db.Exec(`INSERT OR IGNORE INTO alerts(ts, k, sid, sig, sev, class, proto, src, sport, dst, dport, cc, action, iface, real_src) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		a.TS, a.Key, a.SID, a.Sig, a.Sev, a.Class, a.Proto, a.Src, a.Sport, a.Dst, a.Dport, a.CC, a.Action, a.Iface, a.Real)
	if err != nil {
		log.Printf("store alert: %v", err)
		return false
	}
	n, _ := r.RowsAffected()
	return n > 0
}

// AddMinute stores a minute: traffic per interface, per device (all of it),
// per device to the internet (data use) and per country.
func (s *Store) AddMinute(ts int64, traffic, clients, internet map[string][2]int64, countries map[string]int64) {
	tx, err := s.db.Begin()
	if err != nil {
		return
	}
	for k, v := range traffic {
		tx.Exec(`INSERT INTO traffic VALUES(?,?,?,?)`, ts, k, v[0], v[1])
	}
	day := time.UnixMilli(ts).Format("2006-01-02")
	for k, v := range clients {
		n := internet[k]
		tx.Exec(`INSERT INTO clients(ts, ip, down, up, ndown, nup) VALUES(?,?,?,?,?,?)`, ts, k, v[0], v[1], n[0], n[1])
	}
	for k, v := range internet {
		tx.Exec(`INSERT INTO client_daily VALUES(?,?,?,?) ON CONFLICT(day, ip) DO UPDATE SET down=down+excluded.down, up=up+excluded.up`, day, k, v[0], v[1])
	}
	for k, v := range countries {
		tx.Exec(`INSERT INTO countries VALUES(?,?,?)`, ts, k, v)
	}
	if err := tx.Commit(); err != nil {
		log.Printf("store minute: %v", err)
	}
}

func (s *Store) Setting(k string) string {
	var v string
	s.db.QueryRow(`SELECT v FROM settings WHERE k=?`, k).Scan(&v)
	return v
}

func (s *Store) SetSetting(k, v string) error {
	_, err := s.db.Exec(`INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, v)
	return err
}

// ---------- devices ----------

type Device struct {
	MAC       string `json:"mac"`
	IP        string `json:"ip"`
	Name      string `json:"name"`
	Vendor    string `json:"vendor"`
	Iface     string `json:"iface"`
	FirstSeen int64  `json:"firstSeen"`
	LastSeen  int64  `json:"lastSeen"`
}

// UpsertDevices records leases; returns those never seen before.
// On the very first run nothing is reported as new.
func (s *Store) UpsertDevices(leases []Lease, now int64) (fresh []Lease) {
	var count int
	if s.db.QueryRow(`SELECT COUNT(*) FROM devices`).Scan(&count) != nil {
		return nil // the next look stores them
	}
	seed := count == 0
	first := now
	if seed {
		first = 1 // known before fwdash started: not "new"
	}
	for _, l := range leases {
		r, err := s.db.Exec(`INSERT OR IGNORE INTO devices VALUES(?,?,?,?,?,?,?)`, l.MAC, first, now, l.IP, l.Hostname, l.Vendor, l.Iface)
		if err != nil {
			continue
		}
		if n, _ := r.RowsAffected(); n > 0 && !seed {
			fresh = append(fresh, l)
		}
		s.db.Exec(`UPDATE devices SET last_seen=?, ip=?, hostname=CASE WHEN ?<>'' THEN ? ELSE hostname END, vendor=?, iface=? WHERE mac=?`,
			now, l.IP, l.Hostname, l.Hostname, l.Vendor, l.Iface, l.MAC)
	}
	return fresh
}

// AddDevice stores a device that is known from before, first seen then.
func (s *Store) AddDevice(l Lease, first, now int64) error {
	_, err := s.db.Exec(`INSERT OR IGNORE INTO devices VALUES(?,?,?,?,?,?,?)`, l.MAC, first, now, l.IP, l.Hostname, l.Vendor, l.Iface)
	return err
}

// Devices gives all known devices, or an error: half a list would make known ones look new.
func (s *Store) Devices() (map[string]Device, error) {
	out := map[string]Device{}
	rows, err := s.db.Query(`SELECT mac, ip, hostname, vendor, iface, first_seen, last_seen FROM devices`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var d Device
		if err := rows.Scan(&d.MAC, &d.IP, &d.Name, &d.Vendor, &d.Iface, &d.FirstSeen, &d.LastSeen); err != nil {
			return nil, err
		}
		out[d.MAC] = d
	}
	return out, rows.Err()
}

// ---------- notifications ----------

type Notification struct {
	ID    int64  `json:"id"`
	TS    int64  `json:"ts"`
	Kind  string `json:"kind"`
	Title string `json:"title"`
	Body  string `json:"body"`
	Sent  string `json:"sent"`
}

func (s *Store) AddNotification(n Notification) int64 {
	r, err := s.db.Exec(`INSERT INTO notifications VALUES(?,?,?,?,?)`, n.TS, n.Kind, n.Title, n.Body, n.Sent)
	if err != nil {
		return 0
	}
	id, _ := r.LastInsertId()
	return id
}

// Notifications returns up to limit notifications, newest first, older
// than the one with id "before" (0 = from the newest).
func (s *Store) Notifications(before int64, limit int) []Notification {
	out := []Notification{}
	q := `SELECT rowid, ts, kind, title, body, sent FROM notifications`
	args := []any{}
	if before > 0 {
		q += ` WHERE rowid < ?`
		args = append(args, before)
	}
	rows, err := s.db.Query(q+` ORDER BY rowid DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var n Notification
		rows.Scan(&n.ID, &n.TS, &n.Kind, &n.Title, &n.Body, &n.Sent)
		out = append(out, n)
	}
	return out
}

func (s *Store) CountNotifications() (n int64) {
	s.db.QueryRow(`SELECT COUNT(*) FROM notifications`).Scan(&n)
	return
}

// DeleteNotifications removes one (id > 0) or all (id == 0) notifications. What still
// waits to be sent goes too.
func (s *Store) DeleteNotifications(id int64) error {
	return s.inTx(func(tx *sql.Tx) error {
		for _, t := range []string{"outbox", "outbox_acts"} {
			if _, err := tx.Exec(`DELETE FROM `+t+` WHERE ?1=0 OR notif=?1`, id); err != nil {
				return err
			}
		}
		_, err := tx.Exec(`DELETE FROM notifications WHERE ?1=0 OR rowid=?1`, id)
		return err
	})
}

// RecentFw and RecentAlerts refill the live view after a restart.
func (s *Store) RecentFw(limit int) []FwEvent {
	out := []FwEvent{}
	rows, err := s.db.Query(`SELECT ts, action, iface, dir, proto, src, sport, dst, dport, rule, cc FROM fw ORDER BY ts DESC LIMIT ?`, limit)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var e FwEvent
		rows.Scan(&e.TS, &e.Action, &e.Iface, &e.Dir, &e.Proto, &e.Src, &e.Sport, &e.Dst, &e.Dport, &e.Rule, &e.CC)
		out = append(out, e)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// backfillDaily fills client_daily once from the minute history that existed
// before the daily table was added.
func (s *Store) backfillDaily() {
	if s.Setting("dailyBackfilled") == "1" {
		return
	}
	rows, err := s.db.Query(`SELECT ts, ip, down, up FROM clients`)
	if err != nil {
		return
	}
	type k struct{ day, ip string }
	sum := map[k][2]int64{}
	for rows.Next() {
		var ts, d, u int64
		var ip string
		rows.Scan(&ts, &ip, &d, &u)
		key := k{time.UnixMilli(ts).Format("2006-01-02"), ip}
		v := sum[key]
		sum[key] = [2]int64{v[0] + d, v[1] + u}
	}
	rows.Close()
	tx, err := s.db.Begin()
	if err != nil {
		return
	}
	tx.Exec(`DELETE FROM client_daily`)
	for key, v := range sum {
		tx.Exec(`INSERT INTO client_daily VALUES(?,?,?,?)`, key.day, key.ip, v[0], v[1])
	}
	if tx.Commit() == nil {
		s.SetSetting("dailyBackfilled", "1")
		log.Printf("store: monthly totals backfilled from %d device-days of history", len(sum))
	}
}

// RecentlyNotified reports whether an identical notification was stored since ts.
func (s *Store) RecentlyNotified(kind, title, body string, since int64) bool {
	var n int
	s.db.QueryRow(`SELECT COUNT(*) FROM notifications WHERE kind=? AND title=? AND body=? AND ts>=?`, kind, title, body, since).Scan(&n)
	return n > 0
}

// addColumn adds a column unless the table has it already.
func addColumn(db *sql.DB, table, col, typ string) error {
	rows, err := db.Query(`SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return err
	}
	for rows.Next() {
		var n string
		if rows.Scan(&n) == nil && n == col {
			rows.Close()
			return nil
		}
	}
	rows.Close()
	_, err = db.Exec("ALTER TABLE " + table + " ADD COLUMN " + col + " " + typ)
	return err
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// keepDays is how many days the full log is kept (RETENTION_DAYS).
func (s *Store) keepDays() int { return int(s.retention.Hours() / 24) }
