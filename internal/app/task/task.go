// Package task runs the long extension tasks (an image pull) the way
// the receipt-first operations run: ext.start answers with a receipt
// once the task is promised (module.Promise), the task runs after the
// reply, and its outcome is the event service.ext.done or
// service.ext.failed (data the receipt's operation id). A task is no
// plan step: its result is not known when the reply goes, so nothing is
// rolled back. Its progress lines go to a log file kept for its
// operation id (state.ext.task reads it back); a crash that stopped one
// is reported failed at recovery. A task may use one sealed credential
// (the registry credential of a pull), opened for the task alone.
package task

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/outbox"
	"github.com/A1rcreach/AirCLI-CTL/internal/secretref"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Contract is the module's place in the host agent: it reports the tasks'
// outcomes (service.ext.done, service.ext.failed).
var Contract = module.Contract{Module: "task", Emits: []string{"service"}}

// Owner names the module as the owner of the tasks receipts promise.
const Owner = "task"

// Limits of a task's log: the bytes kept, the lines read back.
const (
	MaxLog      = 1 << 20
	MaxLogLines = 500
)

// TopicTaskEvent is the outbox topic for durable task terminal events.
const TopicTaskEvent = "task.event"

type taskEventPayload struct {
	Kind    string `json:"kind"`
	Subject string `json:"subject"`
	Data    string `json:"data"`
}

// Repo is the transactional persistence slice owned by task terminal state + outbox.
type Repo interface {
	port.TaskRepo
	port.OutboxRepo
}

// Module is the long task module.
type Module struct {
	Env      module.Env
	Store    port.UnitOfWork[Repo]
	Outbox   *outbox.Relay
	Journal  journal.Scope[struct{}]
	Backends spi.Backends
	Files    spi.Files
	Creds    spi.Creds
	Log      *slog.Logger
}

func (m *Module) log() *slog.Logger {
	if m.Log != nil {
		return m.Log
	}
	return slog.Default()
}

// RegisterOutbox binds durable task terminal event delivery to relay r.
func (m *Module) RegisterOutbox(r *outbox.Relay) {
	r.Register(TopicTaskEvent, func(ctx context.Context, rec outbox.Record) error {
		var p taskEventPayload
		if err := jsonstrict.Decode([]byte(rec.Payload), &p); err != nil {
			return outbox.Permanent(err)
		}
		if m.Env.Events == nil {
			return outbox.Permanent(errors.New("task event publisher not configured"))
		}
		m.Env.Events.Publish(ctx, event.Kind(p.Kind), p.Subject, p.Data)
		return nil
	})
}

func (m *Module) Ops() []module.OpDef {
	link := access.OpMeta{Mode: access.ModeInternal}
	return []module.OpDef{
		{Op: api.OpExtStart, Meta: link, Effect: module.Journaled, Resource: module.SystemResource, Handler: m.start},
		module.ReadOp(api.OpStateExtTask, link, module.SystemResource, m.read),
	}
}

// work is what a receipt promised: the call, by its receipt.
type work struct {
	Call api.ExtCall `json:"call"`
}

func (m *Module) dir() string { return m.Env.Layout.Tasks() }

// taskDir is a task's directory, made with its receipt: its log and,
// once it ended, its end.
func (m *Module) taskDir(op string) string { return path.Join(m.dir(), op) }

func (m *Module) logPath(op string) string { return path.Join(m.taskDir(op), "log") }

func (m *Module) endPath(op string) string { return path.Join(m.taskDir(op), "end") }

// start checks the call (a long task of the contract, its params, a
// ready runtime, the credential's file), opens the receipt's operation
// and its promise, and answers; the task runs after the reply.
func (m *Module) start(c *module.Call) (any, error) {
	p := c.Params.(*api.ExtCall)
	d, ok := api.Extension(p.Runtime, p.Name)
	if !ok || !d.Long {
		return nil, fault.User(fault.Invalid, "err.detail.host.has_no_long_task", map[string]string{"name": fmt.Sprint(p.Runtime), "task": fmt.Sprint(p.Name)}, "%s has no long task %q", p.Runtime, p.Name)
	}
	if err := module.ExtParams(d, p.Params); err != nil {
		return nil, err
	}
	b, err := m.Backends.For(spi.RuntimeKind(p.Runtime))
	if err != nil {
		return nil, err
	}
	if _, ok := b.(spi.Extension); !ok {
		return nil, fault.User(fault.Unsupported, "err.detail.host.runtime_has_no_extensions", map[string]string{"runtime": fmt.Sprint(p.Runtime)}, "runtime %s has no extensions", p.Runtime)
	}
	if st := b.Probe(c.Ctx); st.State != spi.RuntimeReady {
		if st.Reason.Key != "" {
			return nil, fault.User(fault.Unsupported, st.Reason.Key, st.Reason.Args, "runtime %s is %s: %s", p.Runtime, st.State, st.Reason.Key)
		}
		return nil, fault.User(fault.Unsupported, "err.detail.host.runtime_is", map[string]string{"runtime": fmt.Sprint(p.Runtime), "value": fmt.Sprint(st.State)}, "runtime %s is %s", p.Runtime, st.State)
	}
	if cr := p.Credential; cr != nil {
		if err := secretref.ValidName(cr.Name); err != nil || cr.Version < 1 {
			return nil, fault.User(fault.Invalid, "err.detail.host.credential_version", map[string]string{"credential": fmt.Sprint(cr.Name), "version": fmt.Sprint(cr.Version)}, "credential %q version %d", cr.Name, cr.Version)
		}
		ok, err := m.Files.Exists(m.credPath(*cr))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if !ok || err != nil {
			return nil, fault.User(fault.NotFound, "err.detail.secret.secret_version_machine", map[string]string{"secret": fmt.Sprint(cr.Name), "version": fmt.Sprint(cr.Version)}, "secret %s version %d is not on this machine", cr.Name, cr.Version)
		}
	}
	subject := p.Runtime + " " + p.Name
	op, err := m.Journal.Begin(c.Ctx, string(api.OpExtStart), subject, c.Subject.UID, work{Call: *p}, nil)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	// the receipt comes with its task's directory (removed again when it
	// does not commit)
	if err := m.Files.EnsureDir(m.dir(), 0o700, 0, 0); err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	if err := op.Undo(c.Ctx, journal.RemoveDirs([]string{m.taskDir(op.ID())})); err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	if err := op.Prepared(c.Ctx); err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	if err := m.Files.EnsureDir(m.taskDir(op.ID()), 0o700, 0, 0); err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	if err := op.Applied(c.Ctx); err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	promise, err := module.Promise(c.Ctx, m.Journal, op, Owner, subject, c.Subject.UID, work{Call: *p})
	if err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	if err := op.Commit(c.Ctx); err != nil {
		_ = promise.Abort(c.Ctx, err)
		return nil, op.Abort(c.Ctx, err)
	}
	id := op.ID()
	return module.Receipt{Result: api.OpResult{OpID: id, Text: api.Result("result.task.started", "subject", subject, "id", id)},
		Then: module.Keep(promise, string(api.OpExtStart), func(ctx context.Context) error { return m.run(ctx, id, *p) })}, nil
}

func (m *Module) credPath(cr api.SecretVersion) string {
	return secretref.VersionPath(m.Env.Layout.ServiceSecrets(), secretref.Ref{Name: cr.Name}, cr.Version)
}

// run performs the task and durably records its outcome + terminal event.
// Returning a non-nil error leaves the receipt promise open for crash recovery.
func (m *Module) run(ctx context.Context, id string, p api.ExtCall) error {
	err := m.perform(ctx, id, p)
	subject := p.Runtime + " " + p.Name
	if ferr := m.finish(ctx, id, subject, err); ferr != nil {
		m.log().Error("task terminal persistence failed", "task", id, "subject", subject, "err", ferr)
		return ferr
	}
	return nil
}

func taskEndBody(state, errMsg string) string {
	if state == api.TaskDone {
		return "done"
	}
	return "failed: " + errMsg
}

func (m *Module) syncEndFile(id, state, errMsg string) {
	if err := m.Files.EnsureDir(m.taskDir(id), 0o700, 0, 0); err != nil {
		m.log().Warn("sync task end file: ensure dir failed after db commit", "task", id, "err", err)
		return
	}
	if err := m.Files.WriteFile(m.endPath(id), []byte(taskEndBody(state, errMsg)), 0o600, 0, 0); err != nil {
		m.log().Warn("sync task end file failed after db commit", "task", id, "err", err)
	}
}

// finish atomically persists the durable task outcome + outbox event in one
// SQLite transaction (the single source of truth), then best-effort syncs the
// legacy end file on disk without rolling back committed truth.
func (m *Module) finish(ctx context.Context, id, subject string, runErr error) error {
	state := api.TaskDone
	errMsg := ""
	kind := api.EventServiceExtDone
	if runErr != nil {
		state = api.TaskFailed
		errMsg = runErr.Error()
		kind = api.EventServiceExtFailed
	}
	if m.Store == nil {
		if err := m.Files.WriteFile(m.endPath(id), []byte(taskEndBody(state, errMsg)), 0o600, 0, 0); err != nil {
			return fmt.Errorf("write task end file %s: %w", id, err)
		}
		if m.Env.Events != nil {
			m.Env.Events.Publish(ctx, event.Kind(kind), subject, id)
		}
		return nil
	}
	payload, err := json.Marshal(taskEventPayload{Kind: string(kind), Subject: subject, Data: id})
	if err != nil {
		return err
	}
	now := m.Env.Now().Unix()
	rec := outbox.NewRecord(m.Env.IDs.New(), TopicTaskEvent, "task:terminal:"+id, string(payload), now)
	committed := port.TaskOutcome{TaskID: id, State: state, Error: errMsg, UpdatedAt: now}
	if err := m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
		if err := tx.PutTaskOutcome(committed); err != nil {
			return err
		}
		if got, found, err := tx.GetTaskOutcome(id); err != nil {
			return err
		} else if found {
			committed = got
		}
		return tx.EnqueueOutbox(rec)
	}); err != nil {
		return fmt.Errorf("persist task terminal state %s: %w", id, err)
	}
	if m.Outbox != nil {
		m.Outbox.Wake()
	}
	m.syncEndFile(id, committed.State, committed.Error)
	return nil
}

func (m *Module) perform(ctx context.Context, id string, p api.ExtCall) error {
	w, err := m.Files.OpenCreate(m.logPath(id), 0o600, 0, 0)
	if err != nil {
		return err
	}
	defer w.Close()
	written := 0
	progress := func(line string) {
		if written+len(line)+1 > MaxLog {
			return
		}
		written += len(line) + 1
		_, _ = w.Write([]byte(line + "\n"))
	}
	var secret []byte
	if cr := p.Credential; cr != nil {
		sealed, _, err := m.Files.ReadFile(m.credPath(*cr), 64<<10)
		if err != nil {
			return err
		}
		if secret, err = m.Creds.Open(ctx, sealed); err != nil {
			return err
		}
		defer clear(secret)
	}
	b, err := m.Backends.For(spi.RuntimeKind(p.Runtime))
	if err != nil {
		return err
	}
	x, ok := b.(spi.Extension)
	if !ok {
		return fault.User(fault.Unsupported, "err.detail.host.runtime_has_no_extensions", map[string]string{"runtime": fmt.Sprint(p.Runtime)}, "runtime %s has no extensions", p.Runtime)
	}
	return x.ExtLong(ctx, p.Name, p.Params, secret, progress)
}

// read answers a task's state and the last lines of its log: running
// while it has no end, done or failed after.
func (m *Module) read(c *module.Call) (any, error) {
	id := c.Params.(*api.ExtTaskParams).OpID
	if err := validate.Label(id, "operation id"); err != nil {
		return nil, err
	}
	ok, err := m.Files.Exists(m.taskDir(id))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if !ok || err != nil {
		return nil, fault.User(fault.NotFound, "err.detail.host.no_task", map[string]string{"task": fmt.Sprint(id)}, "no task %s", id)
	}
	log, _, err := m.Files.ReadFile(m.logPath(id), MaxLog+1)
	if err != nil && !errors.Is(err, fault.NotFound) && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	res := api.ExtTaskResult{State: api.TaskRunning, Log: []string{}}
	if s := strings.TrimRight(string(log), "\n"); s != "" {
		res.Log = strings.Split(s, "\n")
	}
	if len(res.Log) > MaxLogLines {
		res.Log = res.Log[len(res.Log)-MaxLogLines:]
	}
	if m.Store != nil {
		var outcome port.TaskOutcome
		var found bool
		if err := m.Store.Read(c.Ctx, func(tx Repo) error {
			var err error
			outcome, found, err = tx.GetTaskOutcome(id)
			return err
		}); err != nil {
			return nil, err
		}
		if found {
			res.State, res.Error = outcome.State, outcome.Error
			return res, nil
		}
	}
	end, _, err := m.Files.ReadFile(m.endPath(id), 64<<10)
	switch {
	case errors.Is(err, fault.NotFound) || errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	case string(end) == "done":
		res.State = api.TaskDone
	default:
		res.State, res.Error = api.TaskFailed, strings.TrimPrefix(string(end), "failed: ")
	}
	return res, nil
}

// Promised settles tasks a crash stopped.
func (m *Module) Promised() module.Promised { return promised{m} }

type promised struct{ m *Module }

func (p promised) Outcomes(json.RawMessage) []string {
	return []string{api.EventServiceExtDone, api.EventServiceExtFailed}
}

// Interrupted reports a task the host agent stopped before it ended: failed,
// whatever part of it the engine finished stays. If SQLite already holds a
// committed terminal outcome (e.g. crash between DB commit and outbox
// delivery), recovery preserves that truth, syncs the end file, and wakes the
// outbox relay instead of overwriting it with failed.
func (p promised) Interrupted(ctx context.Context, raw json.RawMessage, receipt string) error {
	if p.m.Store != nil {
		var outcome port.TaskOutcome
		var found bool
		if err := p.m.Store.Read(ctx, func(tx Repo) error {
			var err error
			outcome, found, err = tx.GetTaskOutcome(receipt)
			return err
		}); err != nil {
			p.m.log().Error("task interrupted: read committed outcome failed", "task", receipt, "err", err)
			return fmt.Errorf("read committed task outcome %s: %w", receipt, err)
		}
		if found {
			p.m.syncEndFile(receipt, outcome.State, outcome.Error)
			if p.m.Outbox != nil {
				p.m.Outbox.Wake()
			}
			return nil
		}
	}
	var w work
	_ = jsonstrict.Decode(raw, &w)
	if p.m.Store == nil {
		if err := p.m.Files.EnsureDir(p.m.taskDir(receipt), 0o700, 0, 0); err != nil {
			p.m.log().Error("task interrupted: ensure dir failed", "task", receipt, "err", err)
			return fmt.Errorf("ensure task dir %s: %w", receipt, err)
		}
	}
	if err := p.m.finish(ctx, receipt, w.Call.Runtime+" "+w.Call.Name, errors.New("the host agent stopped before the task ended")); err != nil {
		p.m.log().Error("task interrupted: persist terminal failed", "task", receipt, "err", err)
		return err
	}
	return nil
}
