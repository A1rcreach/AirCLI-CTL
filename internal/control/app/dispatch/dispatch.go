// Package dispatch is the control plane's single exit for every request:
// decode strictly, decide authorization once, write the audit intent
// (refusing the request when it cannot be written), run the handler (or
// forward the request to the daemon with the grant) and write the audit
// result.
package dispatch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Auditor appends audit records.
type Auditor interface {
	Append(ctx context.Context, r audit.Record) (int64, error)
}

// Authorizer decides whether a caller may perform an operation of a class
// on a resource (control/app/authz).
type Authorizer interface {
	Authorize(ctx context.Context, caller module.Caller, op api.Op, class policy.Class, res policy.Resource) (policy.Decision, error)
	// Revision is the current authorization revision.
	Revision(ctx context.Context) (int64, error)
}

// Daemon is the link to the daemon for the operations the control plane
// does not own (api/forward.go).
type Daemon interface {
	// Describe asks for the class of op and the facts of its target.
	Describe(ctx context.Context, caller module.Caller, op api.Op, params json.RawMessage) (policy.Class, policy.Resource, error)
	// Forward sends the request for caller under grant and passes every
	// response to send; it returns the last one.
	Forward(ctx context.Context, caller module.Caller, grant policy.Decision, revision int64, req api.Request, send func(api.Response) bool) (api.Response, error)
}

// Services gives the facts of a service from the control plane's own
// records (control/app/service): a forwarded operation on a service (the
// daemon names only the service) is decided on them.
type Services interface {
	Resource(ctx context.Context, name string) (policy.Resource, error)
}

// Dispatcher routes, authorizes and audits requests.
type Dispatcher struct {
	Ops      map[api.Op]module.OpDef
	Authz    Authorizer
	Audit    Auditor
	Daemon   Daemon
	Services Services
	// IDs names the control plane's own actions (Internal).
	IDs interface{ New() string }
	// WebReadOnly refuses every write that comes in over the web.
	WebReadOnly bool
}

// describe asks the daemon for the class and target of a forwarded
// operation; a service target gets its facts from the service records.
func (d *Dispatcher) describe(ctx context.Context, caller module.Caller, op api.Op, raw json.RawMessage) (policy.Class, policy.Resource, error) {
	class, res, err := d.Daemon.Describe(ctx, caller, op, raw)
	if err != nil || res.Kind != policy.Service || res.Name == "" || d.Services == nil {
		return class, res, err
	}
	facts, err := d.Services.Resource(ctx, res.Name)
	if err != nil {
		return class, res, err
	}
	res.Service, res.Revision = facts.Service, facts.Revision
	return class, res, nil
}

func web(via string) bool { return via == "web" || strings.HasPrefix(via, "web:") }

// requestHash is the sha256 of what a request asked: the redacted form of
// sensitive params.
func requestHash(op api.Op, raw json.RawMessage, params any) string {
	b := []byte(raw)
	if spec, ok := api.Ops[op]; ok && spec.Sensitive {
		var r any
		if red, ok := params.(api.Redactor); ok {
			r = red.Redacted()
		}
		b, _ = json.Marshal(map[string]any{"op": op, "params": r})
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Dispatch handles one request and sends its responses (several for a
// stream).
func (d *Dispatcher) Dispatch(ctx context.Context, caller module.Caller, requestID string, req api.Request, send func(api.Response) bool) {
	intent := audit.Record{Phase: audit.Intent, RequestID: requestID, User: caller.User, Via: caller.Via, Op: string(req.Op)}
	fail := func(err error) {
		e := module.APIError(err)
		send(api.Response{ID: req.ID, Error: e, RequestID: requestID})
	}
	spec, known := api.Ops[req.Op]
	def, local := d.Ops[req.Op]
	var params any
	var class policy.Class
	var res policy.Resource
	var decideErr error
	write := false
	switch {
	case !known:
		intent.Decision, decideErr = "invalid", api.Errorf(api.CodeInvalid, "unknown operation %s", req.Op)
	default:
		params = spec.New()
		if err := api.DecodeStrict(req.Params, params); err != nil {
			intent.Decision, decideErr = "invalid", err
			break
		}
		var err error
		if local {
			class, write = def.Class, def.Effect == module.Write
			res, err = def.Resource(ctx, caller, params)
		} else if d.Daemon == nil {
			err = api.Errorf(api.CodeInvalid, "unknown operation %s", req.Op)
		} else {
			class, res, err = d.describe(ctx, caller, req.Op, req.Params)
		}
		if err != nil {
			intent.Decision, decideErr = "invalid", err
			break
		}
		dec, err := d.Authz.Authorize(ctx, caller, req.Op, class, res)
		if err != nil {
			intent.Decision, decideErr = "invalid", err
			break
		}
		intent.Rule, intent.Reason = dec.Rule, dec.Reason
		intent.ReasonCode, intent.Roles, intent.AuthzRevision = dec.ReasonCode, dec.Roles, dec.Revision
		intent.Decision = "allow"
		switch {
		case !dec.Allow:
			intent.Decision, decideErr = "deny", api.Errorf(api.CodeDenied, "%s: %s", req.Op, dec.Reason)
		// the read-only mode and the confirmation tiers bind requests of
		// signed-in accounts; an entry's anonymous forms (login, logout,
		// the OIDC token endpoint) are the user's explicit action already
		case local && write && web(caller.Via) && caller.User != "" && d.WebReadOnly:
			intent.Decision, decideErr = "deny", api.Errorf(api.CodeDenied, "%s: the web is read-only in this deployment", req.Op)
		case local && web(caller.Via) && caller.User != "" && req.Confirm != def.Confirm.Token(req.Op):
			want := def.Confirm.Token(req.Op)
			intent.Decision, decideErr = "invalid", api.Errorf(api.CodeInvalid, "%s needs the %s confirmation on the web (confirm=%q)", req.Op, def.Confirm, want)
		}
		if decideErr == nil {
			intent.Reason = dec.Reason
			if res.Name != "" {
				intent.Reason = dec.Reason + " (" + res.Kind + " " + res.Name + ")"
			}
			grant := module.Grant{Decision: dec, Resource: res}
			intent.Request = requestHash(req.Op, req.Params, params)
			if _, err := d.Audit.Append(ctx, intent); err != nil {
				fail(api.Errorf(api.CodeInternal, "audit unavailable: request refused"))
				return
			}
			d.run(ctx, caller, requestID, req, def, local, class, params, grant, intent, send)
			return
		}
	}
	intent.Request = requestHash(req.Op, req.Params, params)
	if _, err := d.Audit.Append(ctx, intent); err != nil {
		fail(api.Errorf(api.CodeInternal, "audit unavailable: request refused"))
		return
	}
	d.result(ctx, intent, "", 0, decideErr)
	fail(decideErr)
}

func (d *Dispatcher) run(ctx context.Context, caller module.Caller, requestID string, req api.Request, def module.OpDef, local bool,
	class policy.Class, params any, grant module.Grant, intent audit.Record, send func(api.Response) bool) {
	rev := grant.Decision.Revision
	// still re-decides a stream before each message once the
	// authorization revision moved past the one it was allowed on: a
	// stream whose caller lost the permission ends with AIR-DENIED.
	still := func() error {
		n, err := d.Authz.Revision(ctx)
		if err != nil || n == rev {
			return err
		}
		dec, err := d.Authz.Authorize(ctx, caller, req.Op, class, grant.Resource)
		if err != nil {
			return err
		}
		if !dec.Allow {
			return api.Errorf(api.CodeDenied, "%s: the permission was withdrawn: %s", req.Op, dec.Reason)
		}
		rev = dec.Revision
		return nil
	}
	if !local {
		var revoked error
		last, err := d.Daemon.Forward(ctx, caller, grant.Decision, grant.Resource.Revision, req, func(r api.Response) bool {
			r.ID, r.RequestID = req.ID, requestID
			if !r.OK || !r.More {
				return true
			}
			if revoked = still(); revoked != nil {
				return false
			}
			r.AuthzRevision = rev
			return send(r)
		})
		switch {
		case revoked != nil:
			err = revoked
		case err == nil && last.Error != nil:
			err = last.Error
		}
		if aerr := d.result(ctx, intent, "", 0, err); aerr != nil && err == nil {
			err = aerr
		}
		if err != nil {
			send(api.Response{ID: req.ID, Error: module.APIError(err), RequestID: requestID})
			return
		}
		last.ID, last.RequestID, last.AuthzRevision = req.ID, requestID, rev
		send(last)
		return
	}
	emit := func(res any) error {
		if err := still(); err != nil {
			return err
		}
		r := reply(req.ID, requestID, res)
		if r.Error != nil {
			return r.Error
		}
		r.More, r.AuthzRevision = true, rev
		if !send(r) {
			return errors.New("client gone")
		}
		return nil
	}
	call := &module.Call{Ctx: port.WithRequest(ctx, requestID), Caller: caller, Grant: grant, RequestID: requestID, Params: params, Emit: emit}
	res, err := safe(def.Handler, call)
	outcome := ""
	if dr, ok := params.(api.DryRunner); ok && dr.Dry() {
		outcome = "dry-run"
	}
	if aerr := d.result(ctx, intent, outcome, call.ExecSeq, err); aerr != nil && err == nil {
		err = aerr
	}
	if err != nil {
		send(api.Response{ID: req.ID, Error: module.APIError(err), RequestID: requestID})
		return
	}
	last := reply(req.ID, requestID, res)
	last.AuthzRevision = rev
	// a write answers with a revision no older than its own change: the
	// next decision the caller sees is made on it or a newer one
	if def.Effect == module.Write {
		if n, err := d.Authz.Revision(ctx); err == nil {
			last.AuthzRevision = n
		}
	}
	send(last)
}

func safe(h module.Handler, c *module.Call) (res any, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fault.New(fault.Internal, "internal error in the control plane (see its journal log for this request)")
		}
	}()
	return h(c)
}

// result writes the audit result of a request (outcome ok, or the
// outcome given: dry-run for a preview); a failure after a successful run
// is reported to the caller.
func (d *Dispatcher) result(ctx context.Context, intent audit.Record, outcome string, execSeq int64, err error) error {
	if outcome == "" {
		outcome = "ok"
	}
	r := audit.Record{Phase: audit.Result, RequestID: intent.RequestID, User: intent.User, Via: intent.Via, Op: intent.Op,
		Request: intent.Request, Outcome: outcome, ExecSeq: execSeq}
	if err != nil {
		// the real reason of a failure the caller is not told (a failed
		// login) is recorded here only
		r.Outcome, r.Code, r.ReasonCode = "error", string(module.Code(err)), fault.ReasonOf(err)
	}
	if _, aerr := d.Audit.Append(context.WithoutCancel(ctx), r); aerr != nil {
		return api.Errorf(api.CodeInternal, "the operation ran but its audit result could not be written")
	}
	return nil
}

// Internal runs one of the control plane's own actions (the reconciler's
// automatic corrections) with the two audit records of a request: an
// allowed intent under rule builtin:<who>, then the result with the
// exec_log seq of the plan it sent. It is no request: the action is
// decided by its own rules (the auto policy), not by an account's
// permissions; the audit records say who did it (via internal:<who>).
func (d *Dispatcher) Internal(ctx context.Context, who, op, reason string, fn func(c *module.Call) error) error {
	id := d.IDs.New()
	intent := audit.Record{Phase: audit.Intent, RequestID: id, Via: "internal:" + who, Op: op, Decision: "allow",
		Rule: "builtin:" + who, Reason: reason}
	sum := sha256.Sum256([]byte(op + "\n" + reason))
	intent.Request = hex.EncodeToString(sum[:])
	if _, err := d.Audit.Append(ctx, intent); err != nil {
		return api.Errorf(api.CodeInternal, "audit unavailable: %s refused", op)
	}
	c := &module.Call{Ctx: port.WithRequest(ctx, id), Caller: module.Caller{Via: intent.Via}, RequestID: id}
	_, err := safe(func(c *module.Call) (any, error) { return nil, fn(c) }, c)
	if aerr := d.result(ctx, intent, "", c.ExecSeq, err); aerr != nil && err == nil {
		err = aerr
	}
	return err
}

func reply(id, requestID string, res any) api.Response {
	raw, err := json.Marshal(res)
	if err != nil {
		return api.Response{ID: id, Error: api.Errorf(api.CodeInternal, "encode result: %v", err), RequestID: requestID}
	}
	return api.Response{ID: id, OK: true, Result: raw, RequestID: requestID}
}
