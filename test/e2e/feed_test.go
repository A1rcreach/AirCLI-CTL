package e2e_test

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/feed"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/reconcile"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// replayFixtures publish a daemon event of one kind and snapshot the state
// its handler changes. Every kind the reader registers a handler for must
// have one: a new handler comes with its replay check.
var replayFixtures = map[string]struct {
	publish  func(w *world.World)
	snapshot func(t *testing.T, w *world.World) string
}{
	// re-delivery skips services already on the current version: the
	// records (revision, installed digest) stay as the first run left them
	"secret.rotated": {
		publish: func(w *world.World) {
			w.App.Scheduler.Events.Publish(context.Background(), "secret.rotated", "replay", "")
		},
		snapshot: func(t *testing.T, w *world.World) string {
			var out string
			_ = w.CTLDB.Read(context.Background(), func(tx port.Tx) error {
				rs, err := tx.ListServices()
				for _, r := range rs {
					out += fmt.Sprintf("%s:%d:%s;", r.Name(), r.Revision, r.ArtifactDigest)
				}
				return err
			})
			return out
		},
	},
	// a replayed scan report writes the same findings (same scan time) and
	// notifies nothing again (keyed by the event and the finding)
	"monitor.scanned": {
		publish: func(w *world.World) {
			_ = w.Files.WriteFile(world.Root+"/replay-stray.txt", []byte("x"), 0o644, 0, 0)
			var r api.MonitorScanInfo
			_ = w.As("alice", api.OpServiceMonitorScan, api.MonitorScanParams{All: true}, &r)
		},
		snapshot: func(t *testing.T, w *world.World) string {
			var out string
			_ = w.CTLDB.Read(context.Background(), func(tx port.Tx) error {
				fs, err := tx.ListFindings(false)
				for _, f := range fs {
					out += fmt.Sprintf("%s:%d:%d:%d;", f.Key, f.FirstSeen, f.LastSeen, f.ResolvedAt)
				}
				ns, err2 := tx.ListNotifications(port.NotifyReader{User: "alice", Admin: true}, port.NotifyFilter{Limit: 200})
				out += fmt.Sprintf("notifications=%d", len(ns))
				if err == nil {
					err = err2
				}
				return err
			})
			return out
		},
	},
	"monitor.scanned_chunk": {
		publish: func(w *world.World) {
			_ = w.Files.WriteFile(world.Root+"/replay-chunk.txt", []byte("x"), 0o644, 0, 0)
			var r api.MonitorScanInfo
			_ = w.As("alice", api.OpServiceMonitorScan, api.MonitorScanParams{All: true}, &r)
		},
		snapshot: func(t *testing.T, w *world.World) string {
			var out string
			_ = w.CTLDB.Read(context.Background(), func(tx port.Tx) error {
				fs, err := tx.ListFindings(false)
				for _, f := range fs {
					out += fmt.Sprintf("%s:%d:%d:%d;", f.Key, f.FirstSeen, f.LastSeen, f.ResolvedAt)
				}
				return err
			})
			return out
		},
	},
	"notify.drafted": {
		publish: func(w *world.World) {
			d, _ := json.Marshal(map[string]any{"topic": "replay", "severity": "warning", "title": map[string]string{"key": "notify.replay.title"},
				"audience": map[string]string{"kind": "admins"}, "dedupe_key": "replay:1"})
			w.App.Scheduler.Events.Publish(context.Background(), "notify.drafted", "replay", string(d))
		},
		snapshot: func(t *testing.T, w *world.World) string {
			var res api.NotifyListResult
			w.Must("alice", api.OpNotifyList, api.NotifyListParams{}, &res)
			b, _ := json.Marshal(res)
			return string(b)
		},
	},
	"host_user.deleted": {
		publish: func(w *world.World) {
			w.App.Scheduler.Events.Publish(context.Background(), "host_user.deleted", "bob", "")
		},
		snapshot: func(t *testing.T, w *world.World) string {
			var out string
			_ = w.CTLDB.Read(context.Background(), func(tx port.Tx) error {
				as, err := tx.ListAccounts()
				for _, a := range as {
					out += fmt.Sprintf("%s:%s:%d:%d;", a.User, a.HostUser, a.HostUID, a.UpdatedAt)
				}
				return err
			})
			return out
		},
	},
}

// The reconcile triggers only ask for a pass: the snapshot runs a pass and
// reads the drift kept and the notifications it produced, so a repeated
// trigger must leave both unchanged.
func init() {
	for _, k := range reconcile.TriggerKinds {
		replayFixtures[k] = struct {
			publish  func(w *world.World)
			snapshot func(t *testing.T, w *world.World) string
		}{
			publish: func(w *world.World) {
				w.App.Scheduler.Events.Publish(context.Background(), event.Kind(k), "replay", "")
			},
			snapshot: func(t *testing.T, w *world.World) string {
				w.Pass(context.Background())
				var out string
				_ = w.CTLDB.Read(context.Background(), func(tx port.Tx) error {
					ds, err := tx.ListDrift()
					for _, d := range ds {
						out += fmt.Sprintf("%s:%s:%d;", d.Service, d.Fingerprint, d.Since)
					}
					return err
				})
				var res api.NotifyListResult
				w.Must("alice", api.OpNotifyList, api.NotifyListParams{}, &res)
				return out + fmt.Sprint(len(res.Notifications))
			},
		}
	}
}

// Delivery to handlers is at least once: running a handler again on the
// same event (a crash between acting and saving) must change nothing.
func TestFeedHandlersIdempotent(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	for _, kind := range w.CTL.Feed.Kinds() {
		f, ok := replayFixtures[kind]
		if !ok {
			t.Errorf("handler of %s has no replay fixture", kind)
			continue
		}
		f.publish(w)
		w.Sync()
		var ev api.Event
		_ = w.CTLDB.Read(context.Background(), func(tx port.Tx) error {
			es, err := tx.ListEvents(0, 100000)
			for _, e := range es {
				if e.Source == "agent" && e.Kind == kind {
					ev = api.Event{Seq: e.SourceSeq, TS: e.TS, Kind: e.Kind, Subject: e.Subject, Data: e.Data}
				}
			}
			return err
		})
		if ev.Seq == 0 {
			t.Fatalf("%s: event not copied", kind)
		}
		before := f.snapshot(t, w)
		if err := w.CTL.Feed.Handle(context.Background(), ev); err != nil {
			t.Fatalf("%s: replay: %v", kind, err)
		}
		if after := f.snapshot(t, w); after != before {
			t.Errorf("%s: replay changed state\nbefore %s\nafter  %s", kind, before, after)
		}
	}
}

// The host agent drops the events the control service saved (events.ack).
func TestOutboxAckPrunes(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.App.Scheduler.Daemon.Publish(context.Background(), "agent.test", "ack", "")
	w.Sync()
	var left []api.Event
	if err := w.Daemon(api.OpEventsFetch, api.EventsFetchParams{}, &left); err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Fatalf("the host agent kept %d saved events", len(left))
	}
	// sequences are never reused after a prune (AUTOINCREMENT): a reused
	// sequence would sit at or below the control service's cursor and be lost
	var cur int64
	_ = w.CTLDB.Read(context.Background(), func(tx port.Tx) (err error) { cur, err = tx.Cursor(feed.Stream); return })
	w.App.Scheduler.Daemon.Publish(context.Background(), "agent.test", "ack", "again")
	if err := w.Daemon(api.OpEventsFetch, api.EventsFetchParams{Since: cur}, &left); err != nil || len(left) != 1 || left[0].Seq <= cur {
		t.Fatalf("event after a prune: %+v (cursor %d, %v)", left, cur, err)
	}
	if world.Code(w.As("alice", api.OpEventsAck, api.EventsAckParams{Through: 1 << 40}, nil)) != api.CodeDenied {
		t.Fatal("an administrator acked the host agent's outbox through the control service")
	}
}
