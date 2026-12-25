package dispatch

import (
	"context"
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
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

// Session is an accepted connection: its kernel peer and whether it is
// the delegate account. The subject is resolved again for every request
// (account and group changes apply at once; a delegate connection acts
// for a different user per request).
type Session struct {
	peer     access.Peer
	opened   access.Subject // the peer as resolved at open (frames that fail before a request is read)
	delegate bool
	// inbound reads the connection's next frame (a session operation's
	// session.input frames); nil: the connection carries no session.
	inbound func() ([]byte, error)
}

// Inbound sets how a session operation reads the connection's next
// frames.
func (s *Session) Inbound(next func() ([]byte, error)) { s.inbound = next }

// Delegate reports whether the connection is the delegate account (the
// host agent gives such connections their own limit).
func (s *Session) Delegate() bool { return s.delegate }

// Resolver resolves a connection's peer: local root or the control
// service's link (refactor-plan T-08). The host agent knows no accounts.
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
	Clock    clock.Clock
	IDs      ids.IDs
	Log      *slog.Logger
	// MaxPerRepresented bounds the requests in flight for one represented
	// user across all delegate connections (0 = 4).
	MaxPerRepresented int
	// HostWrites provisions the Journaled capability handle for host-write
	// operations (Read and Local operations never receive one).
	HostWrites module.HostWriteFactory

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
		d.audit(ctx, unknown(p), "", nil, access.Decision{Rule: "builtin/deny", ReasonCode: access.ReasonBadEnvelope, Detail: err.Error()}, "invalid", api.AsError(err), "")
		return nil, api.ErrorText(api.CodeDenied, api.Detail("err.detail.host.unknown_caller"), "unknown caller")
	}
	return &Session{peer: p, opened: s, delegate: s.User == access.CTLService}, nil
}

func unknown(p access.Peer) access.Subject {
	return access.Subject{UID: p.UID, PID: p.PID, User: "?"}
}

// subject resolves the caller of one request: the connection owner, or
// (on the control service's connection presenting a token) the logged-in user.
func (d *Dispatcher) subject(ctx context.Context, s *Session, req api.Request) (access.Subject, error) {
	conn, err := d.Resolver.Resolve(ctx, s.peer)
	if err != nil {
		return unknown(s.peer), api.ErrorText(api.CodeDenied, api.Detail("err.detail.host.unknown_caller"), "unknown caller")
	}
	if req.Acting != nil {
		return d.acting(conn, s, req)
	}
	if req.Token != "" {
		return conn, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.identity.host_no_session_token"), "the host agent takes no session tokens: accounts sign in at the control service")
	}
	return conn, d.annotate(&conn, req.Via)
}

func (d *Dispatcher) annotate(s *access.Subject, via string) error {
	if via == "" {
		return nil
	}
	if len(via) > 64 {
		return api.ErrorText(api.CodeInvalid, api.Detail("err.detail.host.via_too_long"), "via: at most 64 characters")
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
	d.audit(ctx, s.opened, "", nil, access.Decision{Rule: "builtin/deny", ReasonCode: access.ReasonBadEnvelope, Detail: reason}, "invalid", api.AsError(err), "")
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
		d.audit(ctx, s.opened, "", nil, access.Decision{Rule: "builtin/deny", ReasonCode: access.ReasonBadEnvelope, Detail: "bad envelope"}, "invalid", api.AsError(err), "")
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
		audited, _ := requestDocument(req.Op, req.Params, auditParams(req.Op, req.Params), raw)
		return send(api.Response{Error: d.audit(ctx, subj, req.Op, audited, access.Decision{Rule: "builtin/deny", ReasonCode: access.ReasonDelegationRefused, Detail: "delegation refused"}, "deny", e, "")})
	}
	if subj.Delegate != "" {
		release, ok := d.acquire(subj.User)
		if !ok {
			e := api.ErrorText(api.CodeDenied, api.Detail("err.detail.identity.too_many_inflight", "account", fmt.Sprint(subj.User)), fmt.Sprintf("too many requests in flight for %s", subj.User))
			audited, _ := requestDocument(req.Op, req.Params, auditParams(req.Op, req.Params), raw)
			return send(api.Response{Error: d.audit(ctx, subj, req.Op, audited, access.Decision{Rule: "builtin/deny", ReasonCode: access.ReasonDelegateLimit, Detail: "delegate limit"}, "deny", e, "")})
		}
		defer release()
	}
	if req.Op == api.OpStateTarget {
		return d.describe(ctx, s, subj, req, raw, send)
	}
	if req.Op == api.OpSessionInput {
		e := api.ErrorText(api.CodeDenied, api.Detail("err.detail.identity.outside_session", "op", fmt.Sprint(req.Op)), fmt.Sprintf("%s outside a session: no session operation runs on this connection", req.Op))
		return send(api.Response{Error: d.audit(ctx, subj, req.Op, nil, access.Decision{Rule: "builtin/deny", ReasonCode: access.ReasonOutsideSession, Detail: "input outside a session"}, "deny", e, "")})
	}
	_, ok := d.defs[req.Op]
	if !ok {
		e := api.ErrorText(api.CodeInvalid, api.Detail("err.detail.host.unknown_op", "op", fmt.Sprint(req.Op)), fmt.Sprintf("unknown operation %q", req.Op))
		audited, _ := requestDocument(req.Op, req.Params, auditParams(req.Op, req.Params), raw)
		return send(api.Response{Error: d.audit(ctx, subj, req.Op, audited, access.Decision{Rule: "builtin/deny", ReasonCode: access.ReasonUnknownOp, Detail: "unknown operation"}, "invalid", e, "")})
	}
	spec := api.Ops[req.Op]
	params := spec.New()
	if err := api.DecodeStrict(req.Params, params); err != nil {
		audited, _ := requestDocument(req.Op, req.Params, params, raw)
		return send(api.Response{Error: d.audit(ctx, subj, req.Op, audited, access.Decision{Rule: "builtin/deny", ReasonCode: access.ReasonInvalidRequest, Detail: "bad params"}, "invalid", api.AsError(err), "")})
	}
	audited, err := requestDocument(req.Op, req.Params, params, raw)
	if spec.Sensitive {
		if err != nil {
			e := api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), fmt.Sprintf("sensitive operation %s has no valid redaction projection", req.Op))
			return send(api.Response{Error: d.audit(ctx, subj, req.Op, audited, access.Decision{Rule: "builtin/deny", ReasonCode: access.ReasonInvalidRequest, Detail: "redaction projection unavailable"}, "invalid", e, "")})
		}
		raw = audited
	}
	if p, ok := params.(api.Plaintext); ok && s.peer.TCP() && p.CarriesPlaintext() {
		e := api.ErrorText(api.CodeSafetyCheck, api.Detail("err.detail.secret.tcp", "op", fmt.Sprint(req.Op)), fmt.Sprintf("%s carries secret plaintext: accepted only on the unix link, not over TCP", req.Op))
		return send(api.Response{Error: d.audit(ctx, subj, req.Op, raw, access.Decision{Rule: "builtin/deny", ReasonCode: access.ReasonPlaintext, Detail: "plaintext over tcp"}, "deny", e, "")})
	}
	alive = true
	var emit func(any) error
	if spec.Stream {
		emit = func(v any) error {
			if err := spec.Conforms(req.Op, v); err != nil {
				return err
			}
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
	var recv func() (api.SessionInput, error)
	if spec.Session {
		recv = func() (api.SessionInput, error) {
			if s.inbound == nil {
				return api.SessionInput{}, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.identity.connection_no_session"), "this connection carries no session")
			}
			raw, err := s.inbound()
			if err != nil {
				return api.SessionInput{}, err
			}
			return api.ReadSessionInput(raw)
		}
	}
	if spec.Session {
		// a session owns its connection: it closes when the session ends
		defer func() { alive = false }()
	}
	res, err := d.run(ctx, subj, req.Op, params, raw, emit, recv, grant)
	if err != nil {
		return send(api.Response{Error: api.AsError(err)}) && alive
	}
	var then func(context.Context)
	if r, ok := res.(module.Receipt); ok {
		res, then = r.Result, r.Then
	}
	b, err := json.Marshal(res)
	if err != nil {
		return send(api.Response{Error: api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), fmt.Sprintf("encode: %v", err))})
	}
	sent := send(api.Response{OK: true, Result: b})
	if then != nil {
		// the reply is out (or the client is gone): the effect follows
		go then(context.WithoutCancel(ctx))
	}
	return sent && alive
}

// auditParams is the decoded params used for a sensitive audit projection.
// Decode is best-effort: a refusal before a successful DecodeStrict still
// projects whatever fields could be read (zeros otherwise), matching the
// control plane.
func auditParams(op api.Op, raw json.RawMessage) any {
	spec, ok := api.Ops[op]
	if !ok {
		return nil
	}
	params := spec.New()
	_ = api.DecodeStrict(raw, params)
	return params
}

// requestDocument is the bytes the audit hashes. Sensitive operations use the
// projection from api.Document (which clears the raw params). Others keep the
// original frame, so their digest does not change.
func requestDocument(op api.Op, paramsRaw json.RawMessage, params any, frame []byte) ([]byte, error) {
	body, err := api.Document(op, paramsRaw, params)
	if spec, ok := api.Ops[op]; ok && spec.Sensitive {
		clear(frame)
		return body, err
	}
	return frame, nil
}

// request gives ctx a fresh request id (ids.IDs): logs written with ctx,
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
	r := access.Request{Subject: s, Op: string(def.Op), Meta: def.Meta, Write: def.Effect.Write()}
	res, err := def.Resource(ctx, s, params)
	if err != nil {
		return r, access.Decision{}, err
	}
	r.Resource = res
	return r, Decide(r), nil
}

// Decide is the host agent's only authorization: it knows no accounts (the
// control service decides for them and forwards its grant). Local root and
// the control service's own requests hold every operation.
func Decide(r access.Request) access.Decision {
	deny := func(code, detail string) access.Decision {
		return access.Decision{Rule: "builtin/deny", ReasonCode: code, Detail: detail}
	}
	if !r.Meta.Valid() {
		return deny(access.ReasonUnknownOp, "unknown operation")
	}
	switch r.Subject.User {
	case access.Root:
		return access.Decision{Allow: true, Rule: "builtin/local-root", ReasonCode: access.ReasonLocalRoot, Detail: "local root"}
	case access.CTLService:
		return access.Decision{Allow: true, Rule: "builtin/control-service", ReasonCode: access.ReasonControlService, Detail: "the control service"}
	}
	return deny(access.ReasonNotReachable, "only local root and the control service's channel reach the host agent")
}

func (d *Dispatcher) run(ctx context.Context, s access.Subject, op api.Op, params any, raw []byte, emit func(any) error, recv func() (api.SessionInput, error), grant *api.Grant) (any, error) {
	def, ok := d.defs[op]
	if !ok {
		return nil, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.host.unknown_op", "op", fmt.Sprint(op)), fmt.Sprintf("unknown operation %q", op))
	}
	r, dec, err := d.decide(ctx, s, def, params, grant)
	if err != nil {
		e := toAPI(err)
		return nil, d.audit(ctx, s, op, raw, access.Decision{Rule: "builtin/deny", ReasonCode: access.ReasonInvalidRequest, Detail: "resource"}, "invalid", e, "")
	}
	dec.Target = r.Resource.Target()
	if t, ok := params.(auditTargeter); ok && t.AuditTarget() != "" {
		dec.Target = t.AuditTarget()
	}
	if !dec.Allow {
		e := denied(op, dec)
		return nil, d.audit(ctx, s, op, raw, dec, "deny", e, "")
	}
	if r.Resource.Name != "" {
		// audit names the resource the decision was about
		dec.Detail = fmt.Sprintf("%s (%s %s)", dec.Detail, r.Resource.Kind, r.Resource.Name)
	}
	// a read (a long wait, a stream) ends when its peer hangs up; a write
	// runs to its end whoever is still listening
	runCtx := ctx
	if def.Effect != module.Read {
		runCtx = context.WithoutCancel(ctx)
	}
	call := &module.Call{Ctx: runCtx, Subject: s, Grant: access.Grant{Decision: dec, Resource: r.Resource}, Params: params, Emit: emit, Recv: recv}
	if def.Effect == module.Journaled && d.HostWrites != nil {
		call.HostWrite = d.HostWrites(op, s.UID, func(id string) { call.OpID = id })
	}
	// the intent is written before anything runs: no record, no request
	intent := d.entry(ctx, s, op, raw, dec, "allow", nil, "")
	intent.Phase = audit.Intent
	if api.Ops[op].Sensitive || def.Effect == module.Journaled {
		intent.Body = string(raw)
	}
	if _, err := d.Audit.Record(context.WithoutCancel(ctx), intent); err != nil {
		return nil, api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), fmt.Sprintf("exec_log unavailable, %s refused: %v", op, err))
	}
	// Journaled writes are serialized; Local writes (own bookkeeping
	// tables only) rely on the store's single writer and may run long.
	serial := def.Effect == module.Journaled
	if serial {
		d.writeMu.Lock()
		defer d.writeMu.Unlock()
	}
	res, err := d.safeCall(op, def.Handler, call)
	if err == nil && def.Effect == module.Journaled && d.HostWrites != nil && call.OpID == "" && !call.HostWrite.Used() {
		err = fault.User(fault.Internal, "err.detail.internal", nil, "journaled operation %s completed without recording a journal op", op)
	}
	if err == nil {
		answer := res
		if rc, ok := res.(module.Receipt); ok {
			answer = rc.Result
		}
		err = api.Ops[op].Conforms(op, answer)
	}
	if err != nil {
		e := toAPI(err)
		decision := "allow"
		if e.Code == api.CodeDenied {
			decision = "deny"
		}
		result := d.entry(ctx, s, op, raw, dec, decision, e, call.OpID)
		if _, rerr := d.Audit.Record(context.WithoutCancel(ctx), result); rerr != nil {
			return nil, api.ErrorText(e.Code, api.Detail("err.detail.internal"), fmt.Sprintf("%s (its exec_log result was not written; settled at the next start: %v)", e.Error(), rerr))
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
		return nil, api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), fmt.Sprintf("%s ran but its exec_log result was not written (settled at the next start): %v", op, err))
	}
	if r, ok := res.(execSeqer); ok {
		res = r.WithExecSeq(seq)
	}
	return res, nil
}

// auditTargeter is params that name the target their audit records
// carry instead of the operation's resource (a plan: the CTL request's).
type auditTargeter interface{ AuditTarget() string }

// execSeqer is a result that reports the seq of its own audit record
// (a plan's status: the control service records it as the exec_seq of the
// request that sent the plan).
type execSeqer interface{ WithExecSeq(seq int64) any }

func (d *Dispatcher) safeCall(op api.Op, h module.Handler, c *module.Call) (res any, err error) {
	defer d.recovered(c.Ctx, string(op), &err)
	return h(c)
}

// recovered turns a panic below it into a fault.Internal error and logs
// it with the stack; the host agent keeps serving. Deferred by every step
// that runs module code (resource loaders, handlers) and by Handle.
func (d *Dispatcher) recovered(ctx context.Context, op string, err *error) {
	r := recover()
	if r == nil {
		return
	}
	d.Log.ErrorContext(ctx, "panic recovered", "op", op, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
	*err = fault.User(fault.Internal, "err.detail.host.internal_error_see_journal_log_request", map[string]string{"value": fmt.Sprint(op)}, "internal error in %s (see the journal log for this request)", op)
}

// entry is a request's result record (Phase result); the intent is the
// same record with Phase intent.
func (d *Dispatcher) entry(ctx context.Context, s access.Subject, op api.Op, raw []byte, dec access.Decision, decision string, e *api.Error, opID string) audit.Entry {
	id := module.RequestID(ctx)
	if id == "" {
		id = d.IDs.New() // a connection-level rejection has no request yet
	}
	entry := audit.Entry{
		TS: d.Clock.Now().Unix(), Phase: audit.Result, UID: s.UID, PID: s.PID, Account: s.Name(), Op: string(op), Target: dec.Target,
		Request: sha256hex.Sum(raw), Decision: decision, Rule: dec.Rule, ReasonCode: dec.ReasonCode, Detail: dec.Detail,
		Outcome: "ok", OpID: opID, RequestID: id, Delegate: s.Delegate, Via: s.Via,
	}
	if e != nil {
		entry.Outcome = "error"
		entry.Code = string(e.Code)
		msg := e.Error()
		if len(msg) > 300 {
			msg = msg[:300]
		}
		entry.Detail = dec.Detail + ": " + msg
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
	in.Phase, in.Outcome, in.Code, in.Detail = audit.Intent, "", "", dec.Detail
	if api.Ops[op].Sensitive {
		in.Body = string(raw)
	}
	if _, err := d.Audit.Record(context.WithoutCancel(ctx), in, res); err != nil {
		return api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), fmt.Sprintf("exec_log unavailable, %s refused: %v", op, err))
	}
	return e
}

// apiCodes maps error kinds to API codes: the one place a fault becomes
// a wire error.
var apiCodes = map[fault.Kind]api.Code{
	fault.Invalid: api.CodeInvalid, fault.SafetyCheck: api.CodeSafetyCheck, fault.Denied: api.CodeDenied,
	fault.NotFound: api.CodeNotFound, fault.Conflict: api.CodeConflict, fault.Unsupported: api.CodeUnsupported,
	fault.ServiceFailed: api.CodeServiceFailed, fault.CommandFailed: api.CodeCommandFailed, fault.Internal: api.CodeInternal,
}

// denied is the wire error of a refused decision. The English detail stays
// in Error() for logs and audit.
func denied(op api.Op, dec access.Decision) *api.Error {
	text := api.Detail("err.detail.host.op_denied", "op", fmt.Sprint(op))
	if dec.ReasonCode == access.ReasonNotReachable {
		text = api.Detail("err.detail.service.not_reachable")
	}
	return api.ErrorText(api.CodeDenied, text, fmt.Sprintf("%s: %s", op, dec.Detail))
}

// toAPI converts an error from below into the API error sent to the client.
// It does not change an existing *api.Error. The diagnostic stays in Error().
func toAPI(err error) *api.Error {
	var ae *api.Error
	if errors.As(err, &ae) {
		if ae.Text.Key == "" {
			return api.ErrorText(ae.Code, api.DetailOf(ae.Code), ae.Error())
		}
		return ae
	}
	code, ok := apiCodes[fault.KindOf(err)]
	if !ok {
		code = api.CodeInternal
	}
	diag := ""
	if err != nil {
		diag = err.Error()
	}
	text := api.DetailOf(code)
	if code == api.CodeInternal {
		text = api.DetailOf(api.CodeInternal)
	} else if key, args, ok := fault.UserText(err); ok {
		text = api.Text{Key: key, Args: args}
	}
	return api.ErrorText(code, text, diag)
}
