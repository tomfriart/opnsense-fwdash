package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestMain points STATIC_DIR at the repo's static folder, so tests find the
// country shapes the map reads, wherever they run.
func TestMain(m *testing.M) {
	hashRounds = 1000 // the slow hash is for real passwords
	if os.Getenv("STATIC_DIR") == "" {
		if dir, err := filepath.Abs("../static"); err == nil {
			os.Setenv("STATIC_DIR", dir)
		}
	}
	os.Exit(m.Run())
}

// testApp is a fwdash with an empty database and an OPNsense that never answers.
func testApp(t *testing.T) *App {
	t.Helper()
	st, err := OpenStore(filepath.Join(t.TempDir(), "t.db"), 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	a := NewApp(NewOPN("https://192.0.2.1", "k", "s", false), NewGeo(t.TempDir()), st, NewHub())
	a.notif = NewNotifier(st, NewHub())
	a.loadMore()
	return a
}

// notes gives the texts of the notifications of a kind, oldest first.
func notes(t *testing.T, st *Store, kind string) []string {
	rows, err := st.db.Query(`SELECT body FROM notifications WHERE kind=? ORDER BY ts`, kind)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var b string
		rows.Scan(&b)
		out = append(out, b)
	}
	return out
}
