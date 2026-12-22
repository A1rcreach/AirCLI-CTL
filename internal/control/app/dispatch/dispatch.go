// Package dispatch is the control plane's single exit for every request:
// decode strictly, decide authorization once, write the audit intent
// (refusing the request when it cannot be written), run the handler (or
// forward the request to the host agent with the grant) and write the audit
// result.
package dispatch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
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

// Daemon is the link to the host agent for the operations the control plane
// does not own (api/forward.go).
type Daemon interface {
	// Describe asks for the class of op and the facts of its target.
	Describe(ctx context.Context, caller module.Caller, op api.Op, params json.RawMessage) (policy.Class, policy.Resource, error)
	// Forward sends the request for caller under grant and passes every
	// response to send; it returns the last one.
	Forward(ctx context.Context, caller module.Caller, grant policy.Decision, revision int64, req api.Request, send func(api.Response) bool) (api.Response, error)
	// Classes is the policy class of every operation the host agent defines.
	Classes(ctx context.Context) (map[string]policy.Class, error)
}

// Services gives the facts of a service from the control plane's own
// records (control/app/service): a forwarded operation on a service (the
// host agent names only the service) is decided on them.
type Services interface {
	Resource(ctx context.Context, name string) (policy.Resource, error)
}

// NodeForwarder routes an authorized request to a remote Spoke over its tunnel.
type NodeForwarder interface {
	IsLocal(nodeID string) bool
	ForwardOp(ctx context.Context, nodeID string, req api.Request, send func(api.Response) bool) api.Response
}

// Dispatcher routes, authorizes and audits requests.
type Dispatcher struct {
	Ops      map[api.Op]module.OpDef
	Authz    Authorizer
	Audit    Auditor
	Daemon   Daemon
	Services Services
	Node     NodeForwarder
	// WebReadOnly refuses every write that comes in over the web.
	WebReadOnly bool
	// Contract is the fingerprint of the API contract this build speaks
	// (internal/contract): a signed-in account's web request must carry
	// it, so a console built for another contract learns that before it
	// misreads anything.
	Contract string
	Log      *slog.Logger
}

// describe asks the host agent for the class and target of a forwarded
// operation; a service target gets its facts from the service records.
func (d *Dispatcher) describe(ctx context.Context, caller module.Caller, nodeID string, op api.Op, raw json.RawMessage) (policy.Class, policy.Resource, error) {
	class, res, err := d.Daemon.Describe(ctx, caller, op, raw)
	if err != nil || res.Kind != policy.Service || res.Name == "" || d.Services == nil {
		return class, res, err
	}
	if d.isRemoteNode(nodeID) {
		return class, res, nil
	}
	facts, err := d.Services.Resource(ctx, res.Name)
	if err != nil {
		return class, res, err
	}
	res.Service, res.Revision, res.AttrSets = facts.Service, facts.Revision, facts.AttrSets
	if len(res.AttrSets) == 0 {
		res.BindServiceAttrs()
	}
	return class, res, nil
}

func (d *Dispatcher) isRemoteNode(nodeID string) bool {
	return nodeID != "" && d.Node != nil && !d.Node.IsLocal(nodeID)
}

// rule is how the web treats op: its confirmation tier (the definition's
// for the control service's operations, the operation table's for the
// host agent's) and whether the read-only mode refuses it (a write; for a
// daemon operation, one with a confirmation tier).
func (d *Dispatcher) rule(op api.Op) (api.Confirm, bool) {
	if def, ok := d.Ops[op]; ok {
		return def.Confirm, def.Effect == module.Write
	}
	c := api.Ops[op].Confirm
	return c, c != api.ConfirmNone
}

// target is the policy class of op and the facts of the target params
// name (raw: the params as sent, which a forwarded operation's daemon
// describes).
func (d *Dispatcher) target(ctx context.Context, caller module.Caller, nodeID string, op api.Op, params any, raw json.RawMessage) (policy.Class, policy.Resource, error) {
	if def, ok := d.Ops[op]; ok {
		if d.isRemoteNode(nodeID) {
			return def.Class, policy.Resource{Kind: policy.Node, Name: nodeID}, nil
		}
		res, err := def.Resource(ctx, caller, params)
		return def.Class, res, err
	}
	if d.Daemon == nil {
		return 0, policy.Resource{}, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.host.unknown_op", "op", fmt.Sprint(op)), fmt.Sprintf("unknown operation %s", op))
	}
	return d.describe(ctx, caller, nodeID, op, raw)
}

func web(via string) bool { return via == "web" || strings.HasPrefix(via, "web:") }

// Dispatch handles one request and sends its responses (several for a
// stream).
func (d *Dispatcher) Dispatch(ctx context.Context, caller module.Caller, requestID string, req api.Request, send func(api.Response) bool) {
	intent := audit.Record{Phase: audit.Intent, RequestID: requestID, Account: caller.User, Via: caller.Via, Op: string(req.Op)}
	fail := func(err error) {
		e := module.APIError(err)
		send(api.Response{ID: req.ID, Error: e, RequestID: requestID})
	}
	if r := port.RequestOf(ctx); r != nil {
		// a handler dispatching another request: two write transactions
		// and nested audit records in one request, and a wait on itself;
		// work of its own a request queues, and a loop runs it afterwards
		fail(fault.User(fault.Internal, "err.detail.host.request_dispatched_inside_request", map[string]string{"request": fmt.Sprint(requestID), "outer": fmt.Sprint(r.ID)}, "request %s dispatched inside request %s", requestID, r.ID))
		return
	}
	spec, known := api.Ops[req.Op]
	def, local := d.Ops[req.Op]
	var params any
	var class policy.Class
	var res policy.Resource
	var decideErr error
	write := false
	// kept is the raw params a forwarded sensitive request still has to send.
	// Document clears the original; this copy is wiped when Dispatch returns.
	var kept json.RawMessage
	defer func() { clear(kept) }()
	documented := false
	var docErr error
	document := func() {
		if documented {
			return
		}
		documented = true
		if spec.Sensitive && !local {
			kept = append(json.RawMessage(nil), req.Params...)
		}
		// One projection path: when this refusal skipped DecodeStrict, still
		// project from a best-effort decode so safe fields are kept.
		if params == nil && known {
			params = spec.New()
			_ = api.DecodeStrict(req.Params, params)
		}
		body, err := api.Document(req.Op, req.Params, params)
		docErr = err
		if spec.Sensitive {
			intent.Request = sha256hex.Sum(body)
			intent.Body = string(body)
		} else {
			intent.Request = sha256hex.Sum(req.Params)
		}
		if kept != nil {
			req.Params = kept
		}
	}
	refuseProjection := func() {
		intent.Decision = "invalid"
		intent.Detail = "sensitive request projection unavailable"
		decideErr = api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), fmt.Sprintf("sensitive operation %s has no valid redaction projection", req.Op))
	}
	switch {
	case req.Op == api.OpSessionInput:
		intent.Decision, intent.Rule, intent.ReasonCode, intent.Detail = "deny", "builtin/deny", "outside-session", "input outside a session"
		decideErr = api.ErrorText(api.CodeDenied, api.Detail("err.detail.identity.outside_session", "op", fmt.Sprint(req.Op)), fmt.Sprintf("%s outside a session: no session operation runs on this connection", req.Op))
	case !known:
		intent.Decision, decideErr = "invalid", api.ErrorText(api.CodeInvalid, api.Detail("err.detail.host.unknown_op", "op", fmt.Sprint(req.Op)), fmt.Sprintf("unknown operation %s", req.Op))
	case web(caller.Via) && caller.User != "" && req.Contract != d.Contract:
		intent.Decision, decideErr = "invalid", api.ErrorText(api.CodeContract, api.Detail("err.detail.service.contract_mismatch", "console", fmt.Sprint(req.Contract), "service", fmt.Sprint(d.Contract)), fmt.Sprintf("contract mismatch: the console was built for contract %q, this service speaks %q (reload the console)", req.Contract, d.Contract))
	default:
		params = spec.New()
		if err := api.DecodeStrict(req.Params, params); err != nil {
			intent.Decision, decideErr = "invalid", err
			break
		}
		var tierOf api.Confirm
		tierOf, write = d.rule(req.Op)
		tier, confirm := tierOf.String(), tierOf.Token(req.Op)
		var err error
		class, res, err = d.target(ctx, caller, req.NodeID, req.Op, params, req.Params)
		if err != nil {
			intent.Decision, decideErr = "invalid", err
			break
		}
		intent.Target = res.Target()
		dec, err := d.Authz.Authorize(ctx, caller, req.Op, class, res)
		if err != nil {
			intent.Decision, decideErr = "invalid", err
			break
		}
		intent.Rule, intent.Detail = dec.Rule, dec.Detail
		intent.ReasonCode, intent.Roles, intent.AuthzRevision = dec.ReasonCode, dec.Roles, dec.Revision
		intent.Decision = "allow"
		switch {
		case !dec.Allow:
			intent.Decision, decideErr = "deny", denied(req.Op, caller.User, dec)
		case caller.TokenScopes != nil && !caller.TokenScopes.Allows(string(req.Op), req.NodeID, res.Name):
			intent.Decision, decideErr = "deny", api.ErrorText(api.CodeDenied, api.Detail("err.detail.host.token_scope", "op", fmt.Sprint(req.Op)), fmt.Sprintf("%s: api token scope denied", req.Op))
		// the read-only mode and the confirmation tiers bind requests of
		// signed-in accounts; an entry's anonymous forms (login, logout,
		// the OIDC token endpoint) are the user's explicit action already
		case write && web(caller.Via) && caller.User != "" && d.WebReadOnly:
			intent.Decision, decideErr = "deny", api.ErrorText(api.CodeDenied, api.Detail("err.detail.host.web_readonly", "op", fmt.Sprint(req.Op)), fmt.Sprintf("%s: the web is read-only in this deployment", req.Op))
		case web(caller.Via) && caller.User != "" && req.Confirm != confirm:
			intent.Decision, decideErr = "invalid", api.ErrorText(api.CodeInvalid, api.Detail("err.detail.host.confirm_required", "op", fmt.Sprint(req.Op), "tier", fmt.Sprint(tier), "confirm", fmt.Sprint(confirm)), fmt.Sprintf("%s needs the %s confirmation on the web (confirm=%q)", req.Op, tier, confirm))
		}
		if decideErr == nil {
			intent.Detail = dec.Detail
			if res.Name != "" {
				intent.Detail = dec.Detail + " (" + res.Kind + " " + res.Name + ")"
			}
			grant := module.Grant{Decision: dec, Resource: res}
			document()
			if docErr != nil {
				refuseProjection()
			} else {
				if _, err := d.Audit.Append(ctx, intent); err != nil {
					fail(api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), "audit unavailable: request refused"))
					return
				}
				d.run(ctx, caller, requestID, req, def, local, class, params, grant, intent, send)
				return
			}
		}
	}
	document()
	if docErr != nil && decideErr == nil {
		refuseProjection()
	}
	if _, err := d.Audit.Append(ctx, intent); err != nil {
		fail(api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), "audit unavailable: request refused"))
		return
	}
	d.result(ctx, intent, "", "", 0, decideErr)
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
			return api.ErrorText(api.CodeDenied, api.Detail("err.detail.access.permission_withdrawn", "op", fmt.Sprint(req.Op)), fmt.Sprintf("%s: the permission was withdrawn: %s", req.Op, dec.Detail))
		}
		rev = dec.Revision
		return nil
	}
	if d.isRemoteNode(req.NodeID) {
		var revoked error
		fwdReq := api.Request{
			ID:     req.ID,
			Op:     req.Op,
			Params: req.Params,
			Acting: &api.Acting{Account: caller.User, UID: caller.UID, Host: caller.Host, Via: caller.Via},
		}
		last := d.Node.ForwardOp(ctx, req.NodeID, fwdReq, func(r api.Response) bool {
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
		var err error
		switch {
		case revoked != nil:
			err = revoked
		case last.Error != nil:
			err = last.Error
		}
		if aerr := d.result(ctx, intent, "", "", 0, err); aerr != nil && err == nil {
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
		if aerr := d.result(ctx, intent, "", "", 0, err); aerr != nil && err == nil {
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
		if err := api.Ops[req.Op].Conforms(req.Op, res); err != nil {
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
	if next := module.InboundOf(ctx); next != nil && api.Ops[req.Op].Session {
		call.Recv = func() (api.SessionInput, error) {
			raw, err := next()
			if err != nil {
				return api.SessionInput{}, err
			}
			return api.ReadSessionInput(raw)
		}
	}
	res, err := d.safe(def.Handler, call)
	detail := ""
	if a, ok := res.(module.Audited); ok {
		res, detail = a.Result, a.Detail
	}
	if err == nil {
		err = api.Ops[req.Op].Conforms(req.Op, res)
	}
	outcome := ""
	if dr, ok := params.(api.DryRunner); ok && dr.Dry() {
		outcome = "dry-run"
	}
	if aerr := d.result(ctx, intent, outcome, detail, call.ExecSeq, err); aerr != nil && err == nil {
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

func (d *Dispatcher) safe(h module.Handler, c *module.Call) (res any, err error) {
	defer func() {
		if r := recover(); r != nil {
			log := d.Log
			if log == nil {
				log = slog.Default()
			}
			log.Error("control plane handler panic", "panic", r, "request_id", c.RequestID, "stack", string(debug.Stack()))
			err = fault.User(fault.Internal, "err.detail.host.internal_error_control_plane_see_journal", nil, "internal error in the control plane (see its journal log for this request)")
		}
	}()
	return h(c)
}

// result writes the audit result of a request (outcome ok, or the
// outcome given: dry-run for a preview); a failure after a successful run
// is reported to the caller. Detail is a handler's summary (module.Audited).
func (d *Dispatcher) result(ctx context.Context, intent audit.Record, outcome, detail string, execSeq int64, err error) error {
	if outcome == "" {
		outcome = "ok"
	}
	r := audit.Record{Phase: audit.Result, RequestID: intent.RequestID, Account: intent.Account, Via: intent.Via, Op: intent.Op,
		Target: intent.Target, Request: intent.Request, Outcome: outcome, ExecSeq: execSeq, Detail: detail}
	if err != nil {
		// the real reason of a failure the caller is not told (a failed
		// login) is recorded here only
		r.Outcome, r.Code, r.ReasonCode = "error", string(module.Code(err)), fault.ReasonOf(err)
		if r.Detail == "" {
			r.Detail = err.Error()
		} else {
			r.Detail = r.Detail + ": " + err.Error()
		}
	}
	if _, aerr := d.Audit.Append(context.WithoutCancel(ctx), r); aerr != nil {
		return api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), "the operation ran but its audit result could not be written")
	}
	return nil
}

// denied is the wire error of a refused decision. The English detail stays
// in Error() for logs and audit.
func denied(op api.Op, user string, dec policy.Decision) *api.Error {
	text := api.Detail("err.detail.host.op_denied", "op", fmt.Sprint(op))
	switch dec.ReasonCode {
	case policy.ReasonAccountDisabled:
		text = api.Detail("err.detail.identity.account_disabled", "name", user)
	case policy.ReasonAccountDeleted:
		text = api.Detail("err.detail.identity.account_deleted", "name", user)
	case policy.ReasonAuthzUnavailable:
		text = api.Detail("err.detail.host.authz_unavailable")
	case policy.ReasonNoAccount:
		text = api.Detail("err.detail.http.not_signed_in")
	}
	return api.ErrorText(api.CodeDenied, text, fmt.Sprintf("%s: %s", op, dec.Detail))
}

func reply(id, requestID string, res any) api.Response {
	raw, err := json.Marshal(res)
	if err != nil {
		return api.Response{ID: id, Error: api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), fmt.Sprintf("encode result: %v", err)), RequestID: requestID}
	}
	return api.Response{ID: id, OK: true, Result: raw, RequestID: requestID}
}
