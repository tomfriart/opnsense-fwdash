package main

import (
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// The state snapshot used to be encoded after unlocking, while handlers
// change maps inside it: with -race this test caught the concurrent access.
func TestSnapshotWhileMapsChange(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "t.db"), 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeStore(t, st) })
	a := NewApp(&OPN{}, NewGeo(t.TempDir()), st, NewHub())
	a.loadMore()
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() { // a handler changing paused devices and limits in place
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			a.mu.Lock()
			a.more.Paused["192.168.1.9"] = int64(i)
			a.more.Limits["192.168.1.9"] = float64(i)
			a.muted[i%50] = "x"
			a.mu.Unlock()
			a.sendMore("paused")
		}
	}()
	for i := 0; i < 300; i++ {
		if _, err := a.SnapshotJSON(); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
}

func TestFireOncePerKey(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "t.db"), 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeStore(t, st) })
	n := NewNotifier(st, NewHub())
	cfg := n.Settings()
	cfg.QuietOff = true
	n.Save(cfg)
	// the body changes every time (usage grows), as with data limits
	for i := 0; i < 5; i++ {
		n.FireOnce("data_limit", "limit:1.2.3.4:2026-12:80", "x used 80%", "used "+itoa(80+i)+" GB", false)
		n.last = map[string]time.Time{} // as if 30 minutes passed
	}
	n2 := NewNotifier(st, NewHub()) // and after a restart
	n2.FireOnce("data_limit", "limit:1.2.3.4:2026-12:80", "x used 80%", "used 99 GB", false)
	if c := st.CountNotifications(); c != 1 {
		t.Fatalf("data limit alert sent %d times, want once per month", c)
	}
	n2.FireOnce("data_limit", "limit:1.2.3.4:2027-01:80", "x used 80%", "used 81 GB", false)
	if c := st.CountNotifications(); c != 2 {
		t.Fatalf("next month should alert again, got %d", c)
	}
}

func TestOwnChangesAreNotNews(t *testing.T) {
	notePost("/api/firewall/alias/set_item/u-1")
	now := time.Now().UnixMilli()
	if !ownChange(ConfigChange{TS: now + 2000, Desc: "/api/firewall/alias/set_item/u-1 made changes"}) {
		t.Fatal("backup right after an own write should count as own")
	}
	if ownChange(ConfigChange{TS: now + 5*60*1000, Desc: "/api/firewall/alias/set_item/u-1 made changes"}) {
		t.Fatal("a later change is the user's")
	}
	if ownChange(ConfigChange{TS: now + 2000, Desc: "/api/firewall/filter/set_rule/r-1 made changes"}) {
		t.Fatal("someone else's change in the same minute is news")
	}
}
