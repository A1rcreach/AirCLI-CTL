package e2e_test

import (
	"context"
	"encoding/json"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/feed"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

func stream(t *testing.T, w *world.World) []api.Event {
	t.Helper()
	var evs []api.Event
	if err := w.As("bob", api.OpSystemEvents, api.EventsParams{Limit: 1000}, &evs); err != nil {
		t.Fatal(err)
	}
	return evs
}

// sshd set publishes the business event sshd.updated from the control service
// after the plan committed; a refused or failed set publishes nothing.
func TestCTLBusinessEventAfterCommit(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	count := func() (n int, last api.Event) {
		for _, e := range stream(t, w) {
			if e.Kind == "sshd.updated" {
				n, last = n+1, e
			}
		}
		return
	}
	w.Must("alice", api.OpSshdSet, api.SshdSetParams{Key: "MaxAuthTries", Value: "4"}, nil)
	n, e := count()
	if n != 1 || e.Source != "control" || e.Subject != "MaxAuthTries" || e.Data != "4" {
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
		t.Fatalf("a refused or rolled-back set published sshd.updated (%d)", n)
	}
	daemon := false
	for _, e := range stream(t, w) {
		daemon = daemon || (e.Source == "agent" && e.Kind == "plan.applied")
	}
	if !daemon {
		t.Fatal("the merged stream lacks the host agent's plan.apply")
	}
}

// The reader resumes from its cursor in ctl.db: a restarted reader copies
// only what is new, and a replay of events already copied (a crash between
// acting and saving) adds no duplicates.
func TestOutboxCursorResume(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		w.App.Scheduler.Daemon.Publish(ctx, "agent.test", "resume", "")
	}
	w.Sync()
	copied := func() map[int64]int {
		m := map[int64]int{}
		_ = w.CTLDB.Read(ctx, func(tx port.Tx) error {
			es, err := tx.ListEvents(0, 10000)
			for _, e := range es {
				if e.Source == "agent" {
					m[e.SourceSeq]++
				}
			}
			return err
		})
		return m
	}
	before := copied()
	restarted := *w.CTL.Feed // same store and source: a new run of the control service
	w.App.Scheduler.Daemon.Publish(ctx, "agent.test", "resume", "after")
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

// system.events without follow answers the newest Limit events, oldest
// first, like tail; Before pages back and Since bounds from below. The
// pages together are the whole stream, each event once.
func TestEventsNewestFirstPaging(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	for range 12 {
		w.Must("alice", api.OpGatewayStatus, api.Empty{}, nil)
		w.Must("alice", api.OpSshdSet, api.SshdSetParams{Key: "MaxAuthTries", Value: "4"}, nil)
		w.Must("alice", api.OpSshdSet, api.SshdSetParams{Key: "MaxAuthTries", Value: "5"}, nil)
	}
	page := func(p api.EventsParams) []api.Event {
		t.Helper()
		var evs []api.Event
		w.Must("bob", api.OpSystemEvents, p, &evs)
		return evs
	}
	all := page(api.EventsParams{Limit: 1000})
	if len(all) < 8 {
		t.Fatalf("only %d events", len(all))
	}
	for i := 1; i < len(all); i++ {
		if all[i].Seq <= all[i-1].Seq {
			t.Fatalf("not oldest first at %d: %d after %d", i, all[i].Seq, all[i-1].Seq)
		}
	}
	newest := page(api.EventsParams{Limit: 3})
	if len(newest) != 3 || newest[2].Seq != all[len(all)-1].Seq || newest[0].Seq != all[len(all)-3].Seq {
		t.Fatalf("newest 3: %+v of %d events", newest, len(all))
	}
	// pages back through the stream, three at a time
	var got []api.Event
	var before int64
	for {
		p := page(api.EventsParams{Limit: 3, Before: before})
		if len(p) == 0 {
			break
		}
		got = append(append([]api.Event{}, p...), got...)
		before = p[0].Seq
	}
	if len(got) != len(all) {
		t.Fatalf("pages hold %d events, the stream %d", len(got), len(all))
	}
	for i := range all {
		if got[i].Seq != all[i].Seq {
			t.Fatalf("page order differs at %d", i)
		}
	}
	// since bounds from below and keeps the newest
	if s := page(api.EventsParams{Since: all[len(all)-5].Seq, Limit: 2}); len(s) != 2 || s[1].Seq != all[len(all)-1].Seq {
		t.Fatalf("since: %+v", s)
	}
	if s := page(api.EventsParams{Since: all[len(all)-1].Seq, Limit: 2}); len(s) != 0 {
		t.Fatalf("since the newest: %+v", s)
	}
}

// system.events with follow, like journalctl -f, first sends the newest
// Limit events (an empty first message for 0), then each later one.
func TestEventsFollowNewestThenStream(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	for range 4 {
		w.Must("alice", api.OpSshdSet, api.SshdSetParams{Key: "MaxAuthTries", Value: "4"}, nil)
		w.Must("alice", api.OpSshdSet, api.SshdSetParams{Key: "MaxAuthTries", Value: "5"}, nil)
	}
	var all []api.Event
	w.Must("bob", api.OpSystemEvents, api.EventsParams{Limit: 1000}, &all)
	if len(all) < 4 {
		t.Fatalf("only %d events", len(all))
	}
	decode := func(raw json.RawMessage) []api.Event {
		t.Helper()
		var evs []api.Event
		if err := json.Unmarshal(raw, &evs); err != nil {
			t.Fatal(err)
		}
		return evs
	}
	first, msgs, _ := w.Follow("bob", api.OpSystemEvents, api.EventsParams{Limit: 3, Follow: true})
	if b := decode(first); len(b) != 3 || b[0].Seq != all[len(all)-3].Seq || b[2].Seq != all[len(all)-1].Seq {
		t.Fatalf("backlog: %+v", b)
	}
	quiet, _, _ := w.Follow("bob", api.OpSystemEvents, api.EventsParams{Follow: true})
	if b := decode(quiet); len(b) != 0 {
		t.Fatalf("limit 0 sent a backlog: %+v", b)
	}
	w.Must("alice", api.OpSshdSet, api.SshdSetParams{Key: "MaxAuthTries", Value: "6"}, nil)
	select {
	case raw := <-msgs:
		if evs := decode(raw); len(evs) == 0 || evs[0].Seq <= all[len(all)-1].Seq {
			t.Fatalf("after the backlog: %+v", evs)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no event after the backlog")
	}
}
