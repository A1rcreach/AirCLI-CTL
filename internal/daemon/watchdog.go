package daemon

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sdnotify"
)

// WatchdogInterval reads the systemd watchdog contract (WATCHDOG_USEC,
// and WATCHDOG_PID when set) and returns the heartbeat period: half the
// timeout, as sd_watchdog_enabled(3) recommends. 0 means no watchdog.
func WatchdogInterval(lookup func(string) string, pid int) (time.Duration, error) {
	usec := lookup("WATCHDOG_USEC")
	if usec == "" {
		return 0, nil
	}
	if p := lookup("WATCHDOG_PID"); p != "" && p != strconv.Itoa(pid) {
		return 0, nil // meant for another process
	}
	n, err := strconv.ParseUint(usec, 10, 63)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("WATCHDOG_USEC=%q: want a positive integer", usec)
	}
	return time.Duration(n) * time.Microsecond / 2, nil
}

// Watchdog sends WATCHDOG=1 every interval until ctx ends (the host agent
// starts it after READY=1; systemd restarts the unit if the beats stop).
func Watchdog(ctx context.Context, every time.Duration, notify func(string) error) {
	if every <= 0 {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = notify("WATCHDOG=1")
		}
	}
}

// watchdogFromEnv is WatchdogInterval over the process environment.
func watchdogFromEnv() (time.Duration, error) { return WatchdogInterval(os.Getenv, os.Getpid()) }

// StartWatchdog starts the heartbeat configured by systemd, if any, and
// reports the period (0: not enabled).
func StartWatchdog(ctx context.Context) (time.Duration, error) {
	every, err := watchdogFromEnv()
	if err != nil || every == 0 {
		return 0, err
	}
	go Watchdog(ctx, every, sdnotify.Notify)
	return every, nil
}
