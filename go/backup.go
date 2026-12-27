package main

// A daily copy of the database (data/backups/fwdash-2006-01-02.db, the newest
// BACKUP_KEEP kept, 3 by default, 0 = off), so a damaged database or a bad
// update can be undone with at most a day of history lost.

import (
	"context"
	"database/sql"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// backupTo writes a consistent copy of the open database to dir/name. The copy
// is made under a temporary name first, so a half-written one never looks done.
func backupTo(db *sql.DB, dir, name string) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	f := filepath.Join(dir, name)
	tmp := f + ".part"
	os.Remove(tmp)
	if _, err := db.Exec(`VACUUM INTO '` + strings.ReplaceAll(tmp, "'", "''") + `'`); err != nil {
		os.Remove(tmp)
		return "", err
	}
	return f, os.Rename(tmp, f)
}

// Backup makes today's copy in dir, unless it exists, and keeps the newest
// `keep`. It returns the new file, or "" when there was one already.
func (s *Store) Backup(dir string, keep int, now time.Time) (string, error) {
	name := "fwdash-" + now.Format("2006-01-02") + ".db"
	if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
		return "", nil
	}
	f, err := backupTo(s.db, dir, name)
	if err != nil {
		return "", err
	}
	old, _ := filepath.Glob(filepath.Join(dir, "fwdash-????-??-??.db"))
	sort.Strings(old)
	for len(old) > keep {
		os.Remove(old[0])
		old = old[1:]
	}
	return f, nil
}

func (a *App) backupDaily(context.Context) error {
	if a.backupKeep <= 0 || a.dataDir == "" {
		return nil
	}
	start := time.Now()
	f, err := a.st.Backup(filepath.Join(a.dataDir, "backups"), a.backupKeep, start)
	if f != "" {
		log.Printf("backup: %s (%s)", f, time.Since(start).Round(time.Second))
	}
	return err
}

// hasColumn tells whether a table has a column (older databases may lack one).
func hasColumn(db *sql.DB, table, col string) (bool, error) {
	var n int
	err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?`, table, col).Scan(&n)
	return n > 0, err
}
