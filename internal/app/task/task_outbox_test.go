package task

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/outbox"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/teststore"
)

type spyPublisher struct {
	events []event.Event
}

func (s *spyPublisher) Publish(_ context.Context, k event.Kind, subject, data string) {
	s.events = append(s.events, event.Event{Kind: k, Subject: subject, Data: data})
}

type failFiles struct {
	spi.Files
	existsErr error
	writeErr  error
}

func (f *failFiles) Exists(abs string) (bool, error) {
	if f.existsErr != nil {
		return false, f.existsErr
	}
	return f.Files.Exists(abs)
}

func (f *failFiles) WriteFile(abs string, data []byte, mode uint32, uid, gid int) error {
	if f.writeErr != nil {
		return f.writeErr
	}
	return f.Files.WriteFile(abs, data, mode, uid, gid)
}

type taskUOW struct{ store port.Store }

func (u taskUOW) Read(ctx context.Context, fn func(Repo) error) error {
	return u.store.Read(ctx, func(tx port.Tx) error { return fn(tx) })
}

func (u taskUOW) Write(ctx context.Context, fn func(Repo) error) error {
	return u.store.Write(ctx, func(tx port.Tx) error { return fn(tx) })
}

type failWriteUOW struct {
	base port.UnitOfWork[Repo]
	err  error
}

func (u failWriteUOW) Read(ctx context.Context, fn func(Repo) error) error {
	return u.base.Read(ctx, fn)
}
func (u failWriteUOW) Write(ctx context.Context, fn func(Repo) error) error { return u.err }

type sqliteOutboxStore struct{ store port.Store }

func (s sqliteOutboxStore) ClaimDueOutbox(ctx context.Context, now int64, leaseToken string, leaseUntil int64, limit int) ([]outbox.Record, error) {
	var out []outbox.Record
	err := s.store.Write(ctx, func(tx port.Tx) error {
		var err error
		out, err = tx.ClaimDueOutbox(now, leaseToken, leaseUntil, limit)
		return err
	})
	return out, err
}

func (s sqliteOutboxStore) MarkOutboxSent(ctx context.Context, id, leaseToken string, now int64) error {
	return s.store.Write(ctx, func(tx port.Tx) error { return tx.MarkOutboxSent(id, leaseToken, now) })
}

func (s sqliteOutboxStore) MarkOutboxRetry(ctx context.Context, id, leaseToken string, attempts int, nextAttemptAt int64, lastErr string, now int64) error {
	return s.store.Write(ctx, func(tx port.Tx) error {
		return tx.MarkOutboxRetry(id, leaseToken, attempts, nextAttemptAt, lastErr, now)
	})
}

func (s sqliteOutboxStore) MarkOutboxDead(ctx context.Context, id, leaseToken string, attempts int, lastErr string, now int64) error {
	return s.store.Write(ctx, func(tx port.Tx) error {
		return tx.MarkOutboxDead(id, leaseToken, attempts, lastErr, now)
	})
}

func (s sqliteOutboxStore) ResetLeasedOutbox(ctx context.Context, now int64) (int64, error) {
	var n int64
	err := s.store.Write(ctx, func(tx port.Tx) error {
		var err error
		n, err = tx.ResetLeasedOutbox(now)
		return err
	})
	return n, err
}

func TestTaskOutboxAtomicPersistenceAndRecovery(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := teststore.Open(t, filepath.Join(t.TempDir(), "airctl.db"))
	clk := clock.System{}
	idGen := ids.Random{Clock: clk}
	pub := &spyPublisher{}
	fs := hostfake.NewFiles("/srv/airctl/.airctl/data/host/tasks/t1")
	relay := outbox.NewRelay(outbox.Config{
		Store: sqliteOutboxStore{store: st},
		Now:   clk.Now,
		NewID: idGen.New,
	})
	m := &Module{
		Env:    module.Env{Layout: layout.Layout{Root: "/srv/airctl"}, Clock: clk, IDs: idGen, Events: pub},
		Store:  taskUOW{store: st},
		Outbox: relay,
		Files:  fs,
	}
	m.RegisterOutbox(relay)

	// 1. Atomic write: finish commits task_outcomes + outbox; relay delivers terminal event.
	if err := m.finish(ctx, "t1", "docker pull", nil); err != nil {
		t.Fatalf("finish: %v", err)
	}
	if len(pub.events) != 0 {
		t.Fatalf("event must not be published synchronously before outbox relay, got %d", len(pub.events))
	}
	if _, err := relay.ProcessOnce(ctx); err != nil {
		t.Fatalf("ProcessOnce: %v", err)
	}
	if len(pub.events) != 1 || pub.events[0].Kind != api.EventServiceExtDone || pub.events[0].Data != "t1" {
		t.Fatalf("unexpected delivered events: %+v", pub.events)
	}
	// Read returns durable outcome from SQLite.
	resAny, err := m.read(&module.Call{Ctx: ctx, Params: &api.ExtTaskParams{OpID: "t1"}})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if res := resAny.(api.ExtTaskResult); res.State != api.TaskDone {
		t.Fatalf("expected TaskDone, got %+v", res)
	}

	// 2. End-file write failure must NOT be ignored and must NOT enqueue event.
	writeBoom := errors.New("enospc writing end file")
	mWriteFail := &Module{
		Env:    m.Env,
		Store:  m.Store,
		Outbox: relay,
		Files:  &failFiles{Files: fs, writeErr: writeBoom},
	}
	if err := mWriteFail.finish(ctx, "t2", "docker pull", nil); !errors.Is(err, writeBoom) {
		t.Fatalf("expected %v, got %v", writeBoom, err)
	}
	if _, err := relay.ProcessOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if len(pub.events) != 1 {
		t.Fatalf("failed end-file write must not publish event, got %+v", pub.events)
	}

	// 3. SQLite tx failure must NOT publish event.
	dbBoom := errors.New("sqlite busy")
	if err := fs.EnsureDir("/srv/airctl/.airctl/data/host/tasks/t3", 0o700, 0, 0); err != nil {
		t.Fatal(err)
	}
	mDBFail := &Module{
		Env:    m.Env,
		Store:  failWriteUOW{base: m.Store, err: dbBoom},
		Outbox: relay,
		Files:  fs,
	}
	if err := mDBFail.finish(ctx, "t3", "docker pull", nil); !errors.Is(err, dbBoom) {
		t.Fatalf("expected %v, got %v", dbBoom, err)
	}
	if _, err := relay.ProcessOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if len(pub.events) != 1 {
		t.Fatalf("rolled-back tx must not publish event, got %+v", pub.events)
	}
}

func TestTaskExistsIOErrorNotFoldedToNotFound(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fs := hostfake.NewFiles("/srv/airctl")
	permErr := &os.PathError{Op: "stat", Path: "/srv/airctl/.airctl/data/host/tasks/t1", Err: os.ErrPermission}
	m := &Module{
		Env:      module.Env{Layout: layout.Layout{Root: "/srv/airctl"}},
		Files:    &failFiles{Files: fs, existsErr: permErr},
		Backends: staticBackends{b: readyExtBackend{}},
	}

	_, err := m.read(&module.Call{Ctx: ctx, Params: &api.ExtTaskParams{OpID: "t1"}})
	if !errors.Is(err, os.ErrPermission) {
		t.Fatalf("read: expected os.ErrPermission, got %v", err)
	}
	if fault.KindOf(err) == fault.NotFound {
		t.Fatalf("read: must not fold I/O error into fault.NotFound: %v", err)
	}

	_, err = m.start(&module.Call{
		Ctx: ctx,
		Params: &api.ExtCall{
			Runtime:    "docker",
			Name:       "image.pull",
			Params:     json.RawMessage(`{"image":"alpine:latest"}`),
			Credential: &api.SecretVersion{Name: "reg", Version: 1},
		},
	})
	if !errors.Is(err, os.ErrPermission) {
		t.Fatalf("start: expected os.ErrPermission, got %v", err)
	}
	if fault.KindOf(err) == fault.NotFound {
		t.Fatalf("start: must not fold I/O error into fault.NotFound: %v", err)
	}
}

type readyExtBackend struct {
	spi.Backend
	spi.Extension
}

func (readyExtBackend) Probe(context.Context) spi.RuntimeStatus {
	return spi.RuntimeStatus{State: spi.RuntimeReady}
}

type staticBackends struct {
	spi.Backends
	b spi.Backend
}

func (s staticBackends) For(spi.RuntimeKind) (spi.Backend, error) { return s.b, nil }
func (s staticBackends) Kinds() []spi.RuntimeKind                 { return []spi.RuntimeKind{spi.RuntimeDocker} }
