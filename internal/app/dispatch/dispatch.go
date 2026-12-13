package dispatch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Session is an accepted connection: its kernel peer and whether it is
// the delegate account. The subject is resolved again for every request
// (account and group changes apply at once; a delegate connection acts
// for a different user per request).
type Session struct {
	peer     access.Peer
	opened   access.Subject // the peer as resolved at open (frames that fail before a request is read)
	delegate bool
}

// Delegate reports whether the connection is the delegate account (the
// daemon gives such connections their own limit).
func (s *Session) Delegate() bool { return s.delegate }

// Resolver resolves a connection's peer: local root or the CTL
// service's link (refactor-plan T-08). The daemon knows no accounts.
type Resolver interface {
	Resolve(ctx context.Context, p access.Peer) (access.Subject, error)
}

// Recorder appends to the exec_log chain: all of es in one transaction,
// returning the seq of the last.
type Recorder interface {
	Record(ctx context.Context, es ...audit.Entry) (int64, error)
}

// Dispatcher is the single path from a request to a handler (decode →
// load resource → Decide → handler) and the single audit exit point.
type Dispatcher struct {
	Resolver Resolver
	Audit    Recorder
	Clock    port.Clock
	IDs      port.IDs
	Log      *slog.Logger
	// MaxPerRepresented bounds the requests in flight for one represented
	// user across all delegate connections (0 = 4).
	MaxPerRepresented int

	defs    map[api.Op]module.OpDef
	writeMu sync.Mutex // serializes journaled use cases

	inflightMu sync.Mutex
	inflight   map[string]int // represented user → requests in flight
}

// SetOps installs the operation table (wiring builds it from every
// module's declaration).
func (d *Dispatcher) SetOps(defs map[api.Op]module.OpDef) { d.defs = defs }

// Open resolves a connection's peer into a session. A peer without an
// account is rejected and audited.
func (d *Dispatcher) Open(ctx context.Context, p access.Peer) (*Session, error) {
	s, err := d.Resolver.Resolve(ctx, p)
	if err != nil {
		ctx = d.request(ctx)
		d.Log.ErrorContext(ctx, "resolve peer", "uid", p.UID, "err", err)
		d.audit(ctx, unknown(p), "", nil, access.Decision{Rule: "default-deny", Reason: err.Error()}, "invalid", api.AsError(err), "")
		return nil, api.Errorf(api.CodeDenied, "unknown caller")
	}
	return &Session{peer: p, opened: s, delegate: s.User == access.CTLService}, nil
}

func unknown(p access.Peer) access.Subject {
	return access.Subject{UID: p.UID, PID: p.PID, User: "?"}
}

// subject resolves the caller of one request: the connection owner, or
// (on the CTL service's connection presenting a token) the logged-in user.
func (d *Dispatcher) subject(ctx context.Context, s *Session, req api.Request) (access.Subject, error) {
	conn, err := d.Resolver.Resolve(ctx, s.peer)
	if err != nil {
		return unknown(s.peer), api.Errorf(api.CodeDenied, "unknown caller")
	}
	if req.Acting != nil {
		return d.acting(conn, s, req)
	}
	if req.Token != "" {
		return conn, api.Errorf(api.CodeInvalid, "the daemon takes no session tokens: accounts sign in at the CTL service")
	}
	return conn, d.annotate(&conn, req.Via)
}

func (d *Dispatcher) annotate(s *access.Subject, via string) error {
	if via == "" {
		return nil
	}
	if len(via) > 64 {
		return api.Errorf(api.CodeInvalid, "via: at most 64 characters")
	}
	s.Via = via
	return nil
}

// acquire takes one in-flight slot of a represented user.
func (d *Dispatcher) acquire(user string) (release func(), ok bool) {
	limit := d.MaxPerRepresented
	if limit == 0 {
		limit = 4
	}
	d.inflightMu.Lock()
	defer d.inflightMu.Unlock()
	if d.inflight == nil {
		d.inflight = map[string]int{}
	}
	if d.inflight[user] >= limit {
		return nil, false
	}
	d.inflight[user]++
	return func() {
		d.inflightMu.Lock()
		defer d.inflightMu.Unlock()
		if d.inflight[user]--; d.inflight[user] == 0 {
			delete(d.inflight, user)
		}
	}, true
}

// Reject audits a frame that could not be read.
func (d *Dispatcher) Reject(ctx context.Context, s *Session, reason string, err error) {
	ctx = d.request(ctx)
	d.audit(ctx, s.opened, "", nil, access.Decision{Rule: "default-deny", Reason: reason}, "invalid", api.AsError(err), "")
}

// Handle serves one request frame. reply sends a response (the dispatcher
// sets its ID) and reports whether the client is still there. Handle
// returns false when the connection must close.
func (d *Dispatcher) Handle(ctx context.Context, s *Session, raw []byte, reply func(api.Response) bool) (alive bool) {
	ctx = d.request(ctx)
	rid := module.RequestID(ctx)
	defer func() {
		// last line of defence: a panic outside a handler (encoding,
		// streaming) answers this request and closes the connection
		var err error
		d.recovered(ctx, "dispatch", &err)
		if err != nil {
			_ = reply(api.Response{Error: toAPI(err), RequestID: rid})
			alive = false
		}
	}()
	var req api.Request
	if err := api.DecodeStrict(raw, &req); err != nil {
		// an unreadable frame is not hashed: it might hold a secret value
		d.audit(ctx, s.opened, "", nil, access.Decision{Rule: "default-deny", Reason: "bad envelope"}, "invalid", api.AsError(err), "")
		_ = reply(api.Response{Error: api.AsError(err), RequestID: rid})
		return false
	}
	send := func(r api.Response) bool {
		r.ID = req.ID
		r.RequestID = rid
		return reply(r)
	}
	subj, err := d.subject(ctx, s, req)
	if err != nil {
		e := toAPI(err)
		return send(api.Response{Error: d.audit(ctx, subj, req.Op, raw, access.Decision{Rule: "default-deny", Reason: "delegation"}, "deny", e, "")})
	}
	if subj.Delegate != "" {
		release, ok := d.acquire(subj.User)
		if !ok {
			e := api.Errorf(api.CodeDenied, "too many requests in flight for %s", subj.User)
			return send(api.Response{Error: d.audit(ctx, subj, req.Op, raw, access.Decision{Rule: "default-deny", Reason: "delegate limit"}, "deny", e, "")})
		}
		defer release()
	}
	if req.Op == api.OpAccessDescribe {
		return d.describe(ctx, s, subj, req, raw, send)
	}
	if req.Op == api.OpAccessClasses {
		return d.classes(ctx, subj, req, raw, send)
	}
	def, ok := d.defs[req.Op]
	if !ok {
		e := api.Errorf(api.CodeInvalid, "unknown operation %q", req.Op)
		return send(api.Response{Error: d.audit(ctx, subj, req.Op, raw, access.Decision{Rule: "default-deny", Reason: "unknown op"}, "invalid", e, "")})
	}
	spec := api.Ops[req.Op]
	params := spec.New()
	if spec.Sensitive {
		defer clear(req.Params)
		raw = redacted(req.Op, nil)
	}
	if err := api.DecodeStrict(req.Params, params); err != nil {
		return send(api.Response{Error: d.audit(ctx, subj, req.Op, raw, access.Decision{Rule: "default-deny", Reason: "bad params"}, "invalid", api.AsError(err), "")})
	}
	if spec.Sensitive {
		r, ok := params.(api.Redactor)
		if !ok {
			return send(api.Response{Error: api.Errorf(api.CodeInternal, "sensitive operation %s has no redacted form", req.Op)})
		}
		raw = redacted(req.Op, r.Redacted())
	}
	if p, ok := params.(api.Plaintext); ok && s.peer.TCP && p.CarriesPlaintext() {
		e := api.Errorf(api.CodeUnsafe, "%s carries secret plaintext: accepted only on the unix link, not over TCP", req.Op)
		return send(api.Response{Error: d.audit(ctx, subj, req.Op, raw, access.Decision{Rule: "default-deny", Reason: "plaintext over tcp"}, "deny", e, "")})
	}
	if err := confirmed(def, subj, req); err != nil {
		return send(api.Response{Error: d.audit(ctx, subj, req.Op, raw, access.Decision{Rule: "default-deny", Reason: "unconfirmed"}, "invalid", err, "")})
	}
	alive = true
	var emit func(any) error
	if spec.Stream {
		emit = func(v any) error {
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if !send(api.Response{OK: true, Result: b, More: true}) {
				alive = false
				return errors.New("client gone")
			}
			return nil
		}
	}
	var grant *api.Grant
	if req.Acting != nil {
		grant = &req.Acting.Grant
	}
	res, err := d.run(ctx, subj, req.Op, params, raw, emit, grant)
	if err != nil {
		return send(api.Response{Error: api.AsError(err)}) && alive
	}
	var then func(context.Context)
	if r, ok := res.(module.Receipt); ok {
		res, then = r.Result, r.Then
	}
	b, err := json.Marshal(res)
	if err != nil {
		return send(api.Response{Error: api.Errorf(api.CodeInternal, "encode: %v", err)})
	}
	sent := send(api.Response{OK: true, Result: b})
	if then != nil {
		// the reply is out (or the client is gone): the effect follows
		go then(context.WithoutCancel(ctx))
	}
	return sent && alive
}

// confirmed enforces the confirmation tier of an operation on requests
// the CTL service presents for the web: confirm must be "<tier>:<op>"
// for the op's tier (click for ordinary writes, hold for high-risk ones).
// The CLI, local or remote, confirms on the client ([y/N]).
func confirmed(def module.OpDef, s access.Subject, req api.Request) *api.Error {
	want := def.Confirm.Token(req.Op)
	if s.Delegate != access.CTLService || req.Acting != nil && !web(req.Acting.Via) || req.Confirm == want {
		return nil
	}
	return api.Errorf(api.CodeInvalid, "%s needs the %s confirmation on the web (confirm=%q)", req.Op, def.Confirm, want)
}

// redacted is what a Sensitive request is audited as: the operation and
// its params without the value.
func redacted(op api.Op, params any) []byte {
	b, _ := json.Marshal(map[string]any{"op": op, "params": params})
	return b
}

// request gives ctx a fresh request id (port.IDs): logs written with ctx,
// the audit record and the response all carry it.
func (d *Dispatcher) request(ctx context.Context) context.Context {
	return module.WithRequestID(ctx, d.IDs.New())
}

// decide loads the resource and evaluates policy once.
func (d *Dispatcher) decide(ctx context.Context, s access.Subject, def module.OpDef, params any, grant *api.Grant) (r access.Request, dec access.Decision, err error) {
	defer d.recovered(ctx, string(def.Op), &err)
	if grant != nil {
		return d.granted(ctx, s, def, params, *grant)
	}
	return d.evaluate(ctx, s, def, params)
}

func (d *Dispatcher) evaluate(ctx context.Context, s access.Subject, def module.OpDef, params any) (access.Request, access.Decision, error) {
	r := access.Request{Subject: s, Op: string(def.Op), Class: def.Class, Write: def.Effect.Write()}
	res, err := def.Resource(ctx, s, params)
	if err != nil {
		return r, access.Decision{}, err
	}
	r.Resource = res
	return r, Decide(r), nil
}

// Decide is the daemon's only authorization: it knows no accounts (the
// CTL service decides for them and forwards its grant). Local root and
// the CTL service's own requests hold every operation.
func Decide(r access.Request) access.Decision {
	deny := func(reason string) access.Decision { return access.Decision{Rule: "default-deny", Reason: reason} }
	if r.Class < access.PublicRead || r.Class > access.LinkOnly {
		return deny("unknown operation")
	}
	switch r.Subject.User {
	case access.Root:
		return access.Decision{Allow: true, Rule: "builtin:local-root", Reason: "local root", Scope: access.ScopeFull}
	case access.CTLService:
		return access.Decision{Allow: true, Rule: "builtin:ctl-link", Reason: "the CTL service", Scope: access.ScopeFull}
	}
	return deny("only local root and the CTL service's link reach the daemon")
}

func (d *Dispatcher) run(ctx context.Context, s access.Subject, op api.Op, params any, raw []byte, emit func(any) error, grant *api.Grant) (any, error) {
	def, ok := d.defs[op]
	if !ok {
		return nil, api.Errorf(api.CodeInvalid, "unknown operation %q", op)
	}
	r, dec, err := d.decide(ctx, s, def, params, grant)
	if err != nil {
		e := toAPI(err)
		return nil, d.audit(ctx, s, op, raw, access.Decision{Rule: "default-deny", Reason: "resource"}, "invalid", e, "")
	}
	if !dec.Allow {
		e := api.Errorf(api.CodeDenied, "%s: %s", op, dec.Reason)
		return nil, d.audit(ctx, s, op, raw, dec, "deny", e, "")
	}
	if r.Resource.Name != "" {
		// audit names the resource the decision was about
		dec.Reason = fmt.Sprintf("%s (%s %s)", dec.Reason, r.Resource.Kind, r.Resource.Name)
	}
	call := &module.Call{Ctx: ctx, Subject: s, Grant: access.Grant{Decision: dec, Resource: r.Resource}, Params: params, Emit: emit}
	// the intent is written before anything runs: no record, no request
	intent := d.entry(ctx, s, op, raw, dec, "allow", nil, "")
	intent.Phase = audit.Intent
	if def.Effect == module.Journaled {
		intent.Body = string(raw)
	}
	if _, err := d.Audit.Record(context.WithoutCancel(ctx), intent); err != nil {
		return nil, api.Errorf(api.CodeInternal, "exec_log unavailable, %s refused: %v", op, err)
	}
	// Journaled writes are serialized; Local writes (own bookkeeping
	// tables only) rely on the store's single writer and may run long.
	serial := def.Effect == module.Journaled
	if serial {
		d.writeMu.Lock()
	}
	res, err := d.safeCall(op, def.Handler, call)
	if serial {
		d.writeMu.Unlock()
	}
	if err != nil {
		e := toAPI(err)
		decision := "allow"
		if e.Code == api.CodeDenied {
			decision = "deny"
		}
		result := d.entry(ctx, s, op, raw, dec, decision, e, call.OpID)
		if _, rerr := d.Audit.Record(context.WithoutCancel(ctx), result); rerr != nil {
			return nil, api.Errorf(e.Code, "%s (its exec_log result was not written; settled at the next start: %v)", e.Message, rerr)
		}
		return nil, e
	}
	result := d.entry(ctx, s, op, raw, dec, "allow", nil, call.OpID)
	if def.Effect == module.Journaled {
		reply := res
		if rc, ok := res.(module.Receipt); ok {
			reply = rc.Result
		}
		b, _ := json.Marshal(reply)
		result.Body = string(b)
	}
	seq, err := d.Audit.Record(context.WithoutCancel(ctx), result)
	if err != nil {
		return nil, api.Errorf(api.CodeInternal, "%s ran but its exec_log result was not written (settled at the next start): %v", op, err)
	}
	if r, ok := res.(execSeqer); ok {
		res = r.WithExecSeq(seq)
	}
	return res, nil
}

// execSeqer is a result that reports the seq of its own audit record
// (a plan's status: the CTL service records it as the exec_seq of the
// request that sent the plan).
type execSeqer interface{ WithExecSeq(seq int64) any }

func (d *Dispatcher) safeCall(op api.Op, h module.Handler, c *module.Call) (res any, err error) {
	defer d.recovered(c.Ctx, string(op), &err)
	return h(c)
}

// recovered turns a panic below it into a fault.Internal error and logs
// it with the stack; the daemon keeps serving. Deferred by every step
// that runs module code (resource loaders, handlers) and by Handle.
func (d *Dispatcher) recovered(ctx context.Context, op string, err *error) {
	r := recover()
	if r == nil {
		return
	}
	d.Log.ErrorContext(ctx, "panic recovered", "op", op, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
	*err = fault.New(fault.Internal, "internal error in %s (see the journal log for this request)", op)
}

// entry is a request's result record (Phase result); the intent is the
// same record with Phase intent.
func (d *Dispatcher) entry(ctx context.Context, s access.Subject, op api.Op, raw []byte, dec access.Decision, decision string, e *api.Error, opID string) audit.Entry {
	sum := sha256.Sum256(raw)
	id := module.RequestID(ctx)
	if id == "" {
		id = d.IDs.New() // a connection-level rejection has no request yet
	}
	entry := audit.Entry{
		TS: d.Clock.Now().Unix(), Phase: audit.Result, UID: s.UID, PID: s.PID, User: s.Name(), Op: string(op),
		Request: hex.EncodeToString(sum[:]), Decision: decision, Rule: dec.Rule, Reason: dec.Reason,
		Outcome: "ok", OpID: opID, RequestID: id, Delegate: s.Delegate, Via: s.Via,
	}
	if e != nil {
		entry.Outcome = "error"
		entry.Code = string(e.Code)
		msg := e.Message
		if len(msg) > 300 {
			msg = msg[:300]
		}
		entry.Reason = dec.Reason + ": " + msg
	}
	return entry
}

// audit records a request refused before its handler: its intent and its
// result in one transaction. It returns the error to send: e, or, when
// the records cannot be written, an internal error (the request stays
// refused either way).
func (d *Dispatcher) audit(ctx context.Context, s access.Subject, op api.Op, raw []byte, dec access.Decision, decision string, e *api.Error, opID string) *api.Error {
	res := d.entry(ctx, s, op, raw, dec, decision, e, opID)
	in := res
	in.Phase, in.Outcome, in.Code, in.Reason = audit.Intent, "", "", dec.Reason
	if _, err := d.Audit.Record(context.WithoutCancel(ctx), in, res); err != nil {
		return api.Errorf(api.CodeInternal, "exec_log unavailable, %s refused: %v", op, err)
	}
	return e
}

// apiCodes maps error kinds to API codes: the one place a fault becomes
// a wire error.
var apiCodes = map[fault.Kind]api.Code{
	fault.Invalid: api.CodeInvalid, fault.Unsafe: api.CodeUnsafe, fault.Denied: api.CodeDenied,
	fault.NotFound: api.CodeNotFound, fault.Conflict: api.CodeConflict, fault.Unsupported: api.CodeUnsupported, fault.NotInstalled: api.CodeNotInstalled,
	fault.Unit: api.CodeUnit, fault.Exec: api.CodeExec, fault.Internal: api.CodeInternal,
}

// toAPI converts an error from below into the API error sent to the client.
func toAPI(err error) *api.Error {
	var ae *api.Error
	if errors.As(err, &ae) {
		return ae
	}
	code, ok := apiCodes[fault.KindOf(err)]
	if !ok {
		code = api.CodeInternal
	}
	return api.Errorf(code, "%v", err)
}
