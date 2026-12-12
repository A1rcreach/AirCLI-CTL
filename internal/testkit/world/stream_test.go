package world

import (
	"context"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/feed"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

func stream(t *testing.T, w *World) []api.Event {
	t.Helper()
	var evs []api.Event
	if err := w.As("bob", api.OpSystemEvents, api.EventsParams{Limit: 1000}, &evs); err != nil {
		t.Fatal(err)
	}
	return evs
}

// sshd set publishes the business event sshd.set from the CTL service
// after the plan committed; a refused or failed set publishes nothing.
func TestCTLBusinessEventAfterCommit(t *testing.T) {
	w := New(t)
	count := func() (n int, last api.Event) {
		for _, e := range stream(t, w) {
			if e.Kind == "sshd.set" {
				n, last = n+1, e
			}
		}
		return
	}
	w.Must("alice", api.OpSshdSet, api.SshdSetParams{Key: "MaxAuthTries", Value: "4"}, nil)
	n, e := count()
	if n != 1 || e.Source != "ctl" || e.Subject != "MaxAuthTries" || e.Data != "4" {
		t.Fatalf("after a committed set: %d %+v", n, e)
	}
	if err := w.As("alice", api.OpSshdSet, api.SshdSetParams{Key: "Match", Value: "all"}, nil); err == nil {
		t.Fatal("refused key accepted")
	}
	w.Sshd.Fail = true
	if err := w.As("alice", api.OpSshdSet, api.SshdSetParams{Key: "MaxAuthTries", Value: "5"}, nil); err == nil {
		t.Fatal("set with a failing sshd -t succeeded")
	}
	if n, _ := count(); n != 1 {
		t.Fatalf("a refused or rolled-back set published sshd.set (%d)", n)
	}
	daemon := false
	for _, e := range stream(t, w) {
		daemon = daemon || (e.Source == "daemon" && e.Kind == "plan.apply")
	}
	if !daemon {
		t.Fatal("the merged stream lacks the daemon's plan.apply")
	}
}

// The reader resumes from its cursor in ctl.db: a restarted reader copies
// only what is new, and a replay of events already copied (a crash between
// acting and saving) adds no duplicates.
func TestOutboxCursorResume(t *testing.T) {
	w := New(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		w.App.Scheduler.Daemon.Publish(ctx, "daemon.test", "resume", "")
	}
	w.Sync()
	copied := func() map[int64]int {
		m := map[int64]int{}
		_ = w.CTLDB.Read(ctx, func(tx port.Tx) error {
			es, err := tx.ListEvents(0, 10000)
			for _, e := range es {
				if e.Source == "daemon" {
					m[e.SourceSeq]++
				}
			}
			return err
		})
		return m
	}
	before := copied()
	restarted := *w.CTL.Feed // same store and source: a new run of the CTL service
	w.App.Scheduler.Daemon.Publish(ctx, "daemon.test", "resume", "after")
	if err := restarted.Pass(ctx, 0); err != nil {
		t.Fatal(err)
	}
	after := copied()
	if len(after) != len(before)+1 {
		t.Fatalf("restarted reader copied %d new events, want 1", len(after)-len(before))
	}
	// replay: move the cursor back as if the last save never happened
	_ = w.CTLDB.Write(ctx, func(tx port.Tx) error { return tx.PutCursor(feed.Stream, 0, 0) })
	if err := restarted.Pass(ctx, 0); err != nil {
		t.Fatal(err)
	}
	for seq, n := range copied() {
		if n != 1 {
			t.Fatalf("daemon event %d copied %d times", seq, n)
		}
	}
	if len(copied()) != len(after) {
		t.Fatal("replay lost or added events")
	}
}
