package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// After a power cut fwdash is often up before OPNsense: what could not be read
// at the start is asked again soon, not after the poller's own interval.
func TestEveryRetriesSoonUntilItWorkedOnce(t *testing.T) {
	old := firstRetry
	firstRetry = 5 * time.Millisecond
	defer func() { firstRetry = old }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &App{}
	var n atomic.Int32
	worked := make(chan struct{})
	go a.everyLink(ctx, "test", "", time.Hour, func(context.Context) error {
		if n.Add(1) < 4 {
			return errors.New("not up yet")
		}
		close(worked)
		return nil
	})
	select {
	case <-worked:
	case <-time.After(5 * time.Second):
		t.Fatalf("asked %d times, and then waited for the next hour", n.Load())
	}
	time.Sleep(50 * time.Millisecond)
	if n.Load() != 4 {
		t.Errorf("asked %d times: once it worked, the normal interval counts", n.Load())
	}
}

func TestRetryWaitGrowsToTheInterval(t *testing.T) {
	for _, c := range []struct {
		fails int
		d     time.Duration
		want  time.Duration
	}{{1, time.Hour, 15 * time.Second}, {2, time.Hour, 30 * time.Second}, {5, time.Hour, 4 * time.Minute}, {40, time.Hour, time.Hour}, {1, 5 * time.Second, 5 * time.Second}} {
		if got := retryWait(c.fails, c.d); got != c.want {
			t.Errorf("after %d failures of a poller of %s: %s, want %s", c.fails, c.d, got, c.want)
		}
	}
}
