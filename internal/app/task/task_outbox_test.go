package task

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path"
	"path/filepath"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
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

	// 2. finish writes exclusively to SQLite (never writes a disk end file).
	if err := fs.EnsureDir("/srv/airctl/.airctl/data/host/tasks/t2", 0o700, 0, 0); err != nil {
		t.Fatal(err)
	}
	writeBoom := errors.New("unexpected disk write in finish")
	mWriteFail := &Module{
		Env:    m.Env,
		Store:  m.Store,
		Outbox: relay,
		Files:  &failFiles{Files: fs, writeErr: writeBoom},
	}
	if err := mWriteFail.finish(ctx, "t2", "docker pull", nil); err != nil {
		t.Fatalf("finish must not touch disk files: %v", err)
	}
	if exists, err := fs.Exists(path.Join(m.taskDir("t2"), "end")); err != nil || exists {
		t.Fatalf("legacy end file must not be created: exists=%v err=%v", exists, err)
	}
	if _, err := relay.ProcessOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if len(pub.events) != 2 || pub.events[1].Kind != api.EventServiceExtDone || pub.events[1].Data != "t2" {
		t.Fatalf("expected outbox to deliver t2 done event, got %+v", pub.events)
	}
	resT2Any, err := mWriteFail.read(&module.Call{Ctx: ctx, Params: &api.ExtTaskParams{OpID: "t2"}})
	if err != nil {
		t.Fatalf("read t2: %v", err)
	}
	if resT2 := resT2Any.(api.ExtTaskResult); resT2.State != api.TaskDone || resT2.Error != "" {
		t.Fatalf("expected TaskDone from task_outcomes, got %+v", resT2)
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
	if len(pub.events) != 2 {
		t.Fatalf("rolled-back tx must not publish event, got %+v", pub.events)
	}
}

type emptyEventLog struct{}

func (emptyEventLog) Since(context.Context, int64, int) ([]port.Event, error) { return nil, nil }

func (readyExtBackend) ExtLong(context.Context, string, []byte, []byte, func(string)) error {
	return nil
}

func TestTaskCrashRecoveryAfterCommitBeforeOutboxDeliveryNoSplitBrain(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := teststore.Open(t, filepath.Join(t.TempDir(), "airctl.db"))
	clk := clock.System{}
	idGen := ids.Random{Clock: clk}
	pub := &spyPublisher{}
	fs := hostfake.NewFiles("/srv/airctl/.airctl/data/host/tasks", "/srv/airctl/.airctl/data/host/backups")
	relay := outbox.NewRelay(outbox.Config{
		Store: sqliteOutboxStore{store: st},
		Now:   clk.Now,
		NewID: idGen.New,
	})
	j := journal.New(st, fs, "/srv/airctl/.airctl/data/host/backups", clk, idGen)
	jScope := journal.NewScope(j, func(port.Tx) struct{} { return struct{}{} })

	m := &Module{
		Env:      module.Env{Layout: layout.Layout{Root: "/srv/airctl"}, Clock: clk, IDs: idGen, Events: pub},
		Store:    taskUOW{store: st},
		Outbox:   relay,
		Journal:  jScope,
		Backends: staticBackends{b: readyExtBackend{}},
		Files:    fs,
	}
	m.RegisterOutbox(relay)
	j.Recoverer(string(api.OpExtStart), journal.Recoverer{})
	j.Recoverer(module.PromiseType, module.Promises{
		Journal: jScope,
		Log:     emptyEventLog{},
		Owners:  map[string]module.Promised{Owner: m.Promised()},
	}.Recoverer())

	// 1. Start task -> opens committed ext.start receipt + open receipt.after promise.
	recAny, err := m.start(&module.Call{
		Ctx: ctx,
		Params: &api.ExtCall{
			Runtime: "docker",
			Name:    "image.pull",
			Params:  json.RawMessage(`{"image":"alpine:latest"}`),
		},
	})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	receiptID := recAny.(module.Receipt).Result.(api.OpResult).OpID

	// 2. Task finishes and commits done + outbox event, then crashes BEFORE outbox delivers
	// and BEFORE module.Keep commits the receipt.after promise.
	if err := m.finish(ctx, receiptID, "docker image.pull", nil); err != nil {
		t.Fatalf("finish: %v", err)
	}
	// PutTaskOutcome must also reject any direct overwrite of an already-committed terminal state.
	if err := st.Write(ctx, func(tx port.Tx) error {
		return tx.PutTaskOutcome(port.TaskOutcome{
			TaskID:    receiptID,
			State:     api.TaskFailed,
			Error:     "should not overwrite",
			UpdatedAt: clk.Now().Unix() + 1,
		})
	}); err != nil {
		t.Fatalf("PutTaskOutcome overwrite attempt: %v", err)
	}

	// 3. Restart: Journal.Recover runs before Outbox.ProcessOnce, triggering task.promised.Interrupted.
	if _, err := j.Recover(ctx); err != nil {
		t.Fatalf("Journal.Recover: %v", err)
	}

	// 4. Outbox delivers after recovery.
	if _, err := relay.ProcessOnce(ctx); err != nil {
		t.Fatalf("ProcessOnce: %v", err)
	}

	// Assert zero split-brain across task_outcomes, state.ext.task, and published events.
	var outcome port.TaskOutcome
	var found bool
	if err := st.Read(ctx, func(tx port.Tx) error {
		var err error
		outcome, found, err = tx.GetTaskOutcome(receiptID)
		return err
	}); err != nil {
		t.Fatalf("GetTaskOutcome: %v", err)
	}
	if !found || outcome.State != api.TaskDone || outcome.Error != "" {
		t.Fatalf("task_outcomes corrupted by recovery: found=%v outcome=%+v", found, outcome)
	}
	if exists, err := fs.Exists(path.Join(m.taskDir(receiptID), "end")); err != nil || exists {
		t.Fatalf("recovery must not create legacy end file: exists=%v err=%v", exists, err)
	}

	resAny, err := m.read(&module.Call{Ctx: ctx, Params: &api.ExtTaskParams{OpID: receiptID}})
	if err != nil {
		t.Fatalf("state.ext.task read: %v", err)
	}
	if res := resAny.(api.ExtTaskResult); res.State != api.TaskDone || res.Error != "" {
		t.Fatalf("state.ext.task returned %+v, want TaskDone", res)
	}

	if len(pub.events) != 1 || pub.events[0].Kind != api.EventServiceExtDone || pub.events[0].Data != receiptID {
		t.Fatalf("published events mismatch: %+v", pub.events)
	}
}

func TestTaskRunDBFailureLeavesPromiseOpen(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := teststore.Open(t, filepath.Join(t.TempDir(), "airctl.db"))
	clk := clock.System{}
	idGen := ids.Random{Clock: clk}
	pub := &spyPublisher{}
	fs := hostfake.NewFiles("/srv/airctl/.airctl/data/host/tasks", "/srv/airctl/.airctl/data/host/backups")
	relay := outbox.NewRelay(outbox.Config{
		Store: sqliteOutboxStore{store: st},
		Now:   clk.Now,
		NewID: idGen.New,
	})
	j := journal.New(st, fs, "/srv/airctl/.airctl/data/host/backups", clk, idGen)
	jScope := journal.NewScope(j, func(port.Tx) struct{} { return struct{}{} })

	dbBoom := errors.New("sqlite write failed during finish")
	m := &Module{
		Env:      module.Env{Layout: layout.Layout{Root: "/srv/airctl"}, Clock: clk, IDs: idGen, Events: pub},
		Store:    failWriteUOW{base: taskUOW{store: st}, err: dbBoom},
		Outbox:   relay,
		Journal:  jScope,
		Backends: staticBackends{b: readyExtBackend{}},
		Files:    fs,
	}
	m.RegisterOutbox(relay)
	j.Recoverer(string(api.OpExtStart), journal.Recoverer{})
	j.Recoverer(module.PromiseType, module.Promises{
		Journal: jScope,
		Log:     emptyEventLog{},
		Owners:  map[string]module.Promised{Owner: m.Promised()},
	}.Recoverer())

	recAny, err := m.start(&module.Call{
		Ctx: ctx,
		Params: &api.ExtCall{
			Runtime: "docker",
			Name:    "image.pull",
			Params:  json.RawMessage(`{"image":"alpine:latest"}`),
		},
	})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	rec := recAny.(module.Receipt)
	receiptID := rec.Result.(api.OpResult).OpID

	// Run receipt.Then (module.Keep -> m.run -> m.finish fails on DB write).
	rec.Then(ctx)

	// Promise must remain open (NOT committed) so crash recovery can settle it.
	var promises []port.Operation
	if err := st.Read(ctx, func(tx port.Tx) error {
		ops, err := tx.UnfinishedOps()
		if err != nil {
			return err
		}
		for _, op := range ops {
			if op.Type == module.PromiseType {
				promises = append(promises, op)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("ListOpenOperations: %v", err)
	}
	if len(promises) != 1 {
		t.Fatalf("expected promise to remain open after DB write failure, got %d open promises", len(promises))
	}
	if promises[0].State == journal.Committed {
		t.Fatalf("promise must not be committed after DB write failure: %+v", promises[0])
	}

	// No terminal event may be published and no task_outcome committed.
	if _, err := relay.ProcessOnce(ctx); err != nil {
		t.Fatalf("ProcessOnce: %v", err)
	}
	if len(pub.events) != 0 {
		t.Fatalf("expected no published events after DB write failure, got %+v", pub.events)
	}
	var found bool
	if err := st.Read(ctx, func(tx port.Tx) error {
		_, found, err = tx.GetTaskOutcome(receiptID)
		return err
	}); err != nil {
		t.Fatalf("GetTaskOutcome: %v", err)
	}
	if found {
		t.Fatalf("expected no task_outcome after DB write failure")
	}
}

func TestTaskExistsIOErrorNotFoldedToNotFound(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fs := hostfake.NewFiles("/srv/airctl")
	permErr := &os.PathError{Op: "stat", Path: "/srv/airctl/.airctl/data/host/tasks/t1", Err: os.ErrPermission}
	db := teststore.Open(t, filepath.Join(t.TempDir(), "host.db"))
	m := &Module{
		Env:      module.Env{Layout: layout.Layout{Root: "/srv/airctl"}},
		Store:    taskUOW{store: db},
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

type failReadOutcomeStore struct {
	port.UnitOfWork[Repo]
	readErr error
}

func (f failReadOutcomeStore) Read(_ context.Context, _ func(Repo) error) error {
	return f.readErr
}

func TestInterruptedPropagatesOutcomeReadError(t *testing.T) {
	ctx := context.Background()
	dbErr := errors.New("sqlite busy")
	m := &Module{
		Env:   module.Env{Layout: layout.Layout{Root: "/srv/airctl"}},
		Store: failReadOutcomeStore{readErr: dbErr},
	}
	err := m.Promised().Interrupted(ctx, json.RawMessage(`{}`), "t-err")
	if !errors.Is(err, dbErr) {
		t.Fatalf("Interrupted() = %v, want %v", err, dbErr)
	}
}

func TestFinishPreservesFirstCommittedDBOutcome(t *testing.T) {
	ctx := context.Background()
	db := teststore.Open(t, filepath.Join(t.TempDir(), "host.db"))

	fs := hostfake.NewFiles("/srv/airctl/.airctl/data/host/tasks")
	if err := fs.EnsureDir("/srv/airctl/.airctl/data/host/tasks/t-race", 0o700, 0, 0); err != nil {
		t.Fatal(err)
	}
	m := &Module{
		Env: module.Env{
			Layout: layout.Layout{Root: "/srv/airctl"},
			Clock:  clock.System{},
			IDs:    ids.Random{Clock: clock.System{}},
		},
		Files: fs,
		Store: taskUOW{store: db},
	}
	// First terminal outcome wins in DB: TaskDone.
	if err := m.finish(ctx, "t-race", "docker pull", nil); err != nil {
		t.Fatalf("first finish: %v", err)
	}
	// Second competing call attempts to finish as TaskFailed; DB keeps TaskDone.
	if err := m.finish(ctx, "t-race", "docker pull", errors.New("late failure")); err != nil {
		t.Fatalf("second finish: %v", err)
	}
	resAny, err := m.read(&module.Call{Ctx: ctx, Params: &api.ExtTaskParams{OpID: "t-race"}})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if res := resAny.(api.ExtTaskResult); res.State != api.TaskDone || res.Error != "" {
		t.Fatalf("read = %+v, want TaskDone (first committed DB outcome)", res)
	}
}

func TestTaskReadIgnoresLegacyEndFileOnDisk(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := teststore.Open(t, filepath.Join(t.TempDir(), "host.db"))
	fs := hostfake.NewFiles("/srv/airctl/.airctl/data/host/tasks")
	m := &Module{
		Env: module.Env{
			Layout: layout.Layout{Root: "/srv/airctl"},
			Clock:  clock.System{},
			IDs:    ids.Random{Clock: clock.System{}},
		},
		Files: fs,
		Store: taskUOW{store: db},
	}
	if err := fs.EnsureDir(m.taskDir("t-legacy"), 0o700, 0, 0); err != nil {
		t.Fatal(err)
	}
	// Plant a stray legacy end file on disk while SQLite has no row.
	if err := fs.WriteFile(path.Join(m.taskDir("t-legacy"), "end"), []byte("done"), 0o600, 0, 0); err != nil {
		t.Fatal(err)
	}
	resAny, err := m.read(&module.Call{Ctx: ctx, Params: &api.ExtTaskParams{OpID: "t-legacy"}})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if res := resAny.(api.ExtTaskResult); res.State != api.TaskRunning {
		t.Fatalf("read must ignore legacy disk end file and return TaskRunning, got %+v", res)
	}
	// Once SQLite records TaskFailed, read must return TaskFailed despite disk end="done".
	if err := m.finish(ctx, "t-legacy", "docker pull", errors.New("pull boom")); err != nil {
		t.Fatalf("finish: %v", err)
	}
	resAny, err = m.read(&module.Call{Ctx: ctx, Params: &api.ExtTaskParams{OpID: "t-legacy"}})
	if err != nil {
		t.Fatalf("read after finish: %v", err)
	}
	if res := resAny.(api.ExtTaskResult); res.State != api.TaskFailed || res.Error != "pull boom" {
		t.Fatalf("read = %+v, want TaskFailed/pull boom from SQLite", res)
	}
}

func TestTaskStoreNilFailsClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fs := hostfake.NewFiles("/srv/airctl/.airctl/data/host/tasks")
	m := &Module{
		Env: module.Env{
			Layout: layout.Layout{Root: "/srv/airctl"},
			Clock:  clock.System{},
			IDs:    ids.Random{Clock: clock.System{}},
		},
		Files: fs,
		Store: nil,
	}
	if err := fs.EnsureDir(m.taskDir("t-nil"), 0o700, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := m.finish(ctx, "t-nil", "docker pull", nil); err == nil {
		t.Fatal("finish with nil Store must fail closed")
	}
	if exists, err := fs.Exists(path.Join(m.taskDir("t-nil"), "end")); err != nil || exists {
		t.Fatalf("finish with nil Store must not write end file: exists=%v err=%v", exists, err)
	}
	if _, err := m.read(&module.Call{Ctx: ctx, Params: &api.ExtTaskParams{OpID: "t-nil"}}); err == nil {
		t.Fatal("read with nil Store must fail closed")
	}
	if err := m.Promised().Interrupted(ctx, nil, "t-nil"); err == nil {
		t.Fatal("Interrupted with nil Store must fail closed")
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

func TestTaskStartRejectsNilStore(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := teststore.Open(t, filepath.Join(t.TempDir(), "airctl.db"))
	clk := clock.System{}
	idGen := ids.Random{Clock: clk}
	fs := hostfake.NewFiles("/srv/airctl/.airctl/data/host/backups")
	j := journal.New(st, fs, "/srv/airctl/.airctl/data/host/backups", clk, idGen)
	jScope := journal.NewScope(j, func(port.Tx) struct{} { return struct{}{} })

	m := &Module{
		Env:      module.Env{Layout: layout.Layout{Root: "/srv/airctl"}, Clock: clk, IDs: idGen, Events: &spyPublisher{}},
		Store:    nil,
		Journal:  jScope,
		Backends: staticBackends{b: readyExtBackend{}},
		Files:    fs,
	}

	if _, err := m.start(&module.Call{
		Ctx: ctx,
		Params: &api.ExtCall{
			Runtime: "docker",
			Name:    "image.pull",
			Params:  json.RawMessage(`{"image":"alpine:latest"}`),
		},
	}); err == nil {
		t.Fatal("start with nil Store succeeded, want error")
	}

	// Verify no journal op was opened and task directory was not created.
	var openCount int
	if err := st.Read(ctx, func(tx port.Tx) error {
		ops, err := tx.OpenIntents()
		openCount = len(ops)
		return err
	}); err != nil {
		t.Fatalf("OpenIntents: %v", err)
	}
	if openCount != 0 {
		t.Fatalf("nil Store must not open journal ops, got %d", openCount)
	}
	if exists, err := fs.Exists(m.dir()); err != nil || exists {
		t.Fatalf("nil Store must not create task dir: exists=%v err=%v", exists, err)
	}
}
