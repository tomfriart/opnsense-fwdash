package main

import (
	"path/filepath"
	"testing"
	"time"
)

func TestRollup(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "t.db"), 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	h := now.Add(-2 * time.Hour).UnixMilli()
	for i := 0; i < 5; i++ {
		st.db.Exec(`INSERT INTO fw VALUES(?,?,?,?,?,?,?,?,?,?,?)`, h+int64(i), "block", "WAN", "in", "TCP", "198.51.100.7", 1234, "203.0.113.1", 22, "deny unwanted countries", "NL")
	}
	// an outbound block: the remote side is the destination
	st.db.Exec(`INSERT INTO fw VALUES(?,?,?,?,?,?,?,?,?,?,?)`, h, "block", "LAN", "out", "TCP", "192.168.1.5", 5555, "198.51.100.9", 443, "r", "US")
	st.db.Exec(`INSERT INTO fw VALUES(?,?,?,?,?,?,?,?,?,?,?)`, h, "pass", "LAN", "out", "TCP", "192.168.1.5", 5556, "198.51.100.9", 443, "p", "US")
	st.db.Exec(`INSERT INTO traffic VALUES(?,?,?,?)`, h, "WAN", 100, 50)
	st.db.Exec(`INSERT INTO traffic VALUES(?,?,?,?)`, h+60000, "WAN", 100, 50)
	st.rollup(now)
	var n, bin int64
	st.db.QueryRow(`SELECT SUM(n) FROM fw_h WHERE action='block'`).Scan(&n)
	st.db.QueryRow(`SELECT SUM(bin) FROM traffic_h`).Scan(&bin)
	if n != 6 || bin != 200 {
		t.Fatalf("hourly rollup: blocks %d (want 6), bytes in %d (want 200)", n, bin)
	}
	var remote string
	st.db.QueryRow(`SELECT remote FROM fw_src_d WHERE cc='US'`).Scan(&remote)
	if remote != "198.51.100.9" {
		t.Fatalf("outbound block remote = %q", remote)
	}
	// a second run must not double count
	st.rollup(now.Add(time.Minute))
	st.db.QueryRow(`SELECT SUM(n) FROM fw_h WHERE action='block'`).Scan(&n)
	var src int64
	st.db.QueryRow(`SELECT SUM(n) FROM fw_src_d`).Scan(&src)
	if n != 6 || src != 6 {
		t.Fatalf("after a second run: blocks %d, per-address %d (want 6, 6)", n, src)
	}
}
