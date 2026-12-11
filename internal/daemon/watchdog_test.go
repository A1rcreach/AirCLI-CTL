package daemon

import (
	"context"
	"testing"
	"time"
)

func TestWatchdogInterval(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	for _, c := range []struct {
		m    map[string]string
		want time.Duration
		err  bool
	}{
		{map[string]string{}, 0, false},
		{map[string]string{"WATCHDOG_USEC": "30000000"}, 15 * time.Second, false},
		{map[string]string{"WATCHDOG_USEC": "30000000", "WATCHDOG_PID": "7"}, 15 * time.Second, false},
		{map[string]string{"WATCHDOG_USEC": "30000000", "WATCHDOG_PID": "8"}, 0, false},
		{map[string]string{"WATCHDOG_USEC": "x"}, 0, true},
	} {
		got, err := WatchdogInterval(env(c.m), 7)
		if got != c.want || (err != nil) != c.err {
			t.Errorf("%v: %v %v", c.m, got, err)
		}
	}
}

func TestWatchdogBeats(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	beats := make(chan string, 8)
	go Watchdog(ctx, time.Millisecond, func(s string) error { beats <- s; return nil })
	if s := <-beats; s != "WATCHDOG=1" {
		t.Fatal(s)
	}
	cancel()
}
