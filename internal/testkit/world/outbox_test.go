package world

import (
	"context"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// events.fetch reads after a cursor; with a wait it returns as soon as the
// next event is recorded, without one it answers empty at once.
func TestOutboxFetchWaits(t *testing.T) {
	w := New(t)
	var all []api.Event
	if err := w.Daemon(api.OpEventsFetch, api.EventsFetchParams{}, &all); err != nil {
		t.Fatal(err)
	}
	var head int64
	if len(all) > 0 {
		head = all[len(all)-1].Seq
	}
	var none []api.Event
	start := time.Now()
	if err := w.Daemon(api.OpEventsFetch, api.EventsFetchParams{Since: head}, &none); err != nil || len(none) != 0 || time.Since(start) > 2*time.Second {
		t.Fatalf("fetch without wait: %v %v", none, err)
	}
	go func() {
		time.Sleep(200 * time.Millisecond)
		w.App.Scheduler.Daemon.Publish(context.Background(), "daemon.test", "outbox", "")
	}()
	var got []api.Event
	if err := w.Daemon(api.OpEventsFetch, api.EventsFetchParams{Since: head, WaitMs: 5000}, &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Kind != "daemon.test" || got[0].Seq <= head {
		t.Fatalf("fetch with wait: %+v", got)
	}
}

// events.fetch is link-only: no account reaches it through the CTL service.
func TestOutboxFetchLinkOnly(t *testing.T) {
	w := New(t)
	if Code(w.As("alice", api.OpEventsFetch, api.EventsFetchParams{}, nil)) != api.CodeDenied {
		t.Fatal("an administrator fetched the daemon's outbox through the CTL service")
	}
}
