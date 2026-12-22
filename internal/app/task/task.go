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
	"os"
	"path"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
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

// Module is the long task module.
type Module struct {
	Env      module.Env
	Journal  journal.Scope[struct{}]
	Backends spi.Backends
	Files    spi.Files
	Creds    spi.Creds
}

func (m *Module) Ops() []module.OpDef {
	link := access.OpMeta{Mode: access.ModeInternal}
	return []module.OpDef{
		{Op: api.OpExtStart, Meta: link, Effect: module.Journaled, Resource: module.SystemResource, Handler: m.start},
		{Op: api.OpStateExtTask, Meta: link, Effect: module.Read, Resource: module.SystemResource, Handler: m.read},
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
		if ok, err := m.Files.Exists(m.credPath(*cr)); err != nil || !ok {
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
		Then: module.Keep(promise, string(api.OpExtStart), func(ctx context.Context) { m.run(ctx, id, *p) })}, nil
}

func (m *Module) credPath(cr api.SecretVersion) string {
	return secretref.VersionPath(m.Env.Layout.ServiceSecrets(), secretref.Ref{Name: cr.Name}, cr.Version)
}

// run performs the task and reports its outcome.
func (m *Module) run(ctx context.Context, id string, p api.ExtCall) {
	err := m.perform(ctx, id, p)
	subject := p.Runtime + " " + p.Name
	if err != nil {
		_ = m.Files.WriteFile(m.endPath(id), []byte("failed: "+err.Error()), 0o600, 0, 0)
		m.Env.Events.Publish(ctx, api.EventServiceExtFailed, subject, id)
		return
	}
	_ = m.Files.WriteFile(m.endPath(id), []byte("done"), 0o600, 0, 0)
	m.Env.Events.Publish(ctx, api.EventServiceExtDone, subject, id)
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
	if ok, err := m.Files.Exists(m.taskDir(id)); err != nil || !ok {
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
// whatever part of it the engine finished stays.
func (p promised) Interrupted(ctx context.Context, raw json.RawMessage, receipt string) {
	var w work
	_ = jsonstrict.Decode(raw, &w)
	_ = p.m.Files.EnsureDir(p.m.taskDir(receipt), 0o700, 0, 0)
	_ = p.m.Files.WriteFile(p.m.endPath(receipt), []byte("failed: the host agent stopped before the task ended"), 0o600, 0, 0)
	p.m.Env.Events.Publish(ctx, api.EventServiceExtFailed, w.Call.Runtime+" "+w.Call.Name, receipt)
}
