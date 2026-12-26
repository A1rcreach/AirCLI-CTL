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
	"net"
	"reflect"
	"runtime/debug"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/hostcap"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

// Auditor appends audit records.
type Auditor interface {
	Append(ctx context.Context, r audit.Record) (int64, error)
}

// PDP is the single Policy Decision Point (control/app/authz).
type PDP interface {
	Revision(ctx context.Context) (int64, error)
	Snapshot(ctx context.Context, c module.Caller) authz.Snapshot
	StillValid(ctx context.Context, snap authz.Snapshot, req authz.DecideRequest) (authz.Snapshot, module.Decision, bool, error)
}

// Daemon is the link to the host agent for the operations the control plane
// does not own (api/forward.go).
type Daemon interface {
	// Describe asks for the facts of op's target. OpMeta comes from the contract.
	Describe(ctx context.Context, caller module.Caller, op api.Op, params json.RawMessage) (module.Resource, error)
	// Forward sends the request for caller under grant and passes every
	// response to send; it returns the last one.
	Forward(ctx context.Context, caller module.Caller, grant module.Decision, revision int64, req api.Request, send func(api.Response) bool) (api.Response, error)
}

// Services gives the facts of a service from the control plane's own
// records (control/app/service): a forwarded operation on a service (the
// host agent names only the service) is decided on them.
type Services interface {
	Resource(ctx context.Context, name string) (module.Resource, error)
}

// NodeForwarder routes describe and authorized execution to a remote Spoke.
type NodeForwarder interface {
	IsLocal(nodeID string) bool
	LocalID() string
	Describe(ctx context.Context, nodeID string, p api.NodeDescribeParams) (api.NodeDescribed, error)
	ForwardOp(ctx context.Context, nodeID string, req api.Request, send func(api.Response) bool) api.Response
	OpenSession(ctx context.Context, nodeID string, req api.Request) (net.Conn, error)
	DropPlan(ctx context.Context, nodeID, id string) error
}

// Dispatcher is the control plane's Policy Enforcement Point (PEP).
type Dispatcher struct {
	Ops      map[api.Op]module.OpDef
	PDP      PDP
	Audit    Auditor
	Daemon   Daemon
	Services Services
	Node     NodeForwarder
	// HostCaps supplies the live host-capability snapshot on this execution node
	// for operations declaring OpDef.HostCap.
	HostCaps module.HostCapabilitySource
	// DropPlan deletes a stored reconcile plan after a failed request or
	// authorization change that withdrew plan issuance.
	DropPlan func(id string)
	// WebReadOnly refuses every write that comes in over the web.
	WebReadOnly bool
	// Contract is the fingerprint of the API contract this build speaks.
	Contract string
	Log      *slog.Logger
}

func (d *Dispatcher) remoteNode(nodeID string) bool {
	return nodeID != "" && d.Node != nil && !d.Node.IsLocal(nodeID)
}

func (d *Dispatcher) isRemoteNode(op api.Op, nodeID string) bool {
	return op.NodeLocal() && d.remoteNode(nodeID)
}

func actingControl(c module.Caller, dec module.Decision, resourceRev int64) *api.Acting {
	return &api.Acting{Account: c.User, UID: c.UID, Via: c.Via, Control: controlOf(dec, resourceRev)}
}

// rule is how the web treats op: its confirmation tier (the definition's
// for the control service's operations, the operation table's for the
// host agent's) and whether the read-only mode refuses it (a write, from
// the authoritative module definition or api.Spec.Effect).
func (d *Dispatcher) rule(op api.Op) (api.Confirm, bool) {
	if def, ok := d.Ops[op]; ok {
		return def.Confirm, def.Effect == module.Write
	}
	spec := api.Ops[op]
	return spec.Confirm, spec.Effect == api.EffectWrite
}

// Rule returns the web confirmation tier and whether op is a write.
func (d *Dispatcher) Rule(op api.Op) (api.Confirm, bool) { return d.rule(op) }

// IsWebReadOnly reports whether web console writes are disabled.
func (d *Dispatcher) IsWebReadOnly() bool { return d.WebReadOnly }

// LocalOp looks up a registered local operation definition.
func (d *Dispatcher) LocalOp(op api.Op) (module.OpDef, bool) {
	def, ok := d.Ops[op]
	return def, ok
}

// RemoteNode reports whether nodeID targets a remote Spoke.
func (d *Dispatcher) RemoteNode(nodeID string) bool { return d.remoteNode(nodeID) }

// IsRemoteOp reports whether op runs on a remote Spoke for nodeID.
func (d *Dispatcher) IsRemoteOp(op api.Op, nodeID string) bool { return d.isRemoteNode(op, nodeID) }

// Facts returns the OpMeta and Resource facts of op on nodeID.
// It loads the same resource Decide uses and does not authorize.
func (d *Dispatcher) Facts(ctx context.Context, caller module.Caller, nodeID string, op api.Op, params any, raw json.RawMessage) (api.OpMeta, module.Resource, error) {
	meta, res, _, err := d.loadFacts(ctx, caller, nodeID, string(op), params, raw)
	return meta, res, err
}

// RemoteDescribeMany queries a remote node for multiple operations in one describe.
func (d *Dispatcher) RemoteDescribeMany(ctx context.Context, nodeID string, asks []api.NodeDescribeAsk) ([]api.NodeDescribed, error) {
	if d.Node == nil {
		return nil, api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.node.offline", "node", fmt.Sprint(nodeID)), fmt.Sprintf("node %s is offline", nodeID))
	}
	out, err := d.Node.Describe(ctx, nodeID, api.NodeDescribeParams{Many: asks})
	if err != nil {
		return nil, err
	}
	if len(out.Many) != len(asks) {
		return nil, api.ErrorText(api.CodeInternal, api.Detail("err.detail.ctl.node_s_described_d_operations_want_d", "node", fmt.Sprint(nodeID), "got", fmt.Sprint(len(out.Many)), "want", fmt.Sprint(len(asks))), fmt.Sprintf("node %s described %d operations, want %d", nodeID, len(out.Many), len(asks)))
	}
	return out.Many, nil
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
	if known && !req.Op.NodeLocal() {
		req.NodeID = ""
	}
	def, local := d.Ops[req.Op]
	var params any
	var meta api.OpMeta
	var res module.Resource
	var decideErr error
	var snap authz.Snapshot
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
	case req.Acting != nil:
		intent.Decision, intent.Rule, intent.ReasonCode, intent.Detail = "deny", "builtin/deny", authz.ReasonInternalOp, "clients may not send Acting"
		decideErr = api.ErrorText(api.CodeDenied, api.Detail("err.detail.ctl.s_internal", "value", fmt.Sprint(req.Op)), "clients may not send Acting")
	default:
		params = spec.New()
		if err := api.DecodeStrict(req.Params, params); err != nil {
			intent.Decision, decideErr = "invalid", err
			break
		}
		var tierOf api.Confirm
		tierOf, write = d.rule(req.Op)
		tier, confirm := tierOf.String(), tierOf.Token(req.Op)
		if req.Op == api.OpNodeDescribe {
			intent.Decision, intent.Rule, intent.ReasonCode, intent.Detail = "deny", "builtin/deny", authz.ReasonInternalOp, "node.describe is internal"
			decideErr = api.ErrorText(api.CodeDenied, api.Detail("err.detail.ctl.s_internal", "value", fmt.Sprint(req.Op)), fmt.Sprintf("%s: internal", req.Op))
			break
		}
		got, err := d.Decide(ctx, caller, req.NodeID, string(req.Op), params, req.Params)
		if err != nil {
			intent.Decision, decideErr = "invalid", err
			if module.Code(err) == api.CodeUnavailable {
				intent.Decision = "error"
			}
			break
		}
		meta, res, snap = got.Meta, got.Resource, got.Snap
		dec := got.Decision
		intent.Target = res.Target()
		intent.Rule, intent.Detail = dec.Rule, dec.Detail
		intent.ReasonCode, intent.Roles, intent.AuthzRevision = dec.ReasonCode, dec.Roles, dec.Revision
		intent.Decision = "allow"
		switch {
		case !dec.Allow:
			intent.Decision, decideErr = "deny", denied(req.Op, caller.User, dec)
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
			if res.ID != "" {
				intent.Detail = dec.Detail + " (" + res.Type + " " + res.ID + ")"
			}
			grant := module.Grant{Decision: dec, Resource: res, Hub: got.Hub}
			document()
			if docErr != nil {
				refuseProjection()
			} else {
				if _, err := d.Audit.Append(ctx, intent); err != nil {
					fail(api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), "audit unavailable: request refused"))
					return
				}
				d.run(ctx, caller, requestID, req, def, local, meta, snap, params, grant, intent, send)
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
	meta api.OpMeta, snap authz.Snapshot, params any, grant module.Grant, intent audit.Record, send func(api.Response) bool) {
	guard := d.newStreamGuard(ctx, caller, req, meta, snap, params, grant)
	scopeRes := grant.Resource
	if d.isRemoteNode(req.Op, req.NodeID) {
		if api.Ops[req.Op].Session {
			d.runRemoteSession(ctx, caller, requestID, req, meta, snap, grant, intent, send)
			return
		}
		if api.Ops[req.Op].Stream && def.StreamFilter != nil {
			err := fault.User(fault.Denied, "err.detail.dispatch.s_s", map[string]string{
				"op":     fmt.Sprint(req.Op),
				"detail": "forwarded streaming operation with per-item filter is not supported",
			}, "%s: forwarded streaming operation with per-item filter is not supported", req.Op)
			_ = d.result(ctx, intent, "", "", 0, err)
			send(api.Response{ID: req.ID, Error: module.APIError(err), RequestID: requestID})
			return
		}
		var revoked error
		initialFields := grant.Decision.Fields
		acting := actingControl(caller, grant.Decision, grant.Resource.Revision)
		acting.Control.Adopt = grant.Hub.Adopt
		acting.Control.Apply = grant.Hub.Apply
		acting.Control.Show = grant.Hub.Show
		fwdReq := api.Request{
			ID:     req.ID,
			Op:     req.Op,
			Params: req.Params,
			NodeID: req.NodeID,
			Acting: acting,
		}
		last := d.Node.ForwardOp(ctx, req.NodeID, fwdReq, func(r api.Response) bool {
			r.ID, r.RequestID = req.ID, requestID
			if !r.OK || !r.More {
				return true
			}
			gated, gerr := guard.GateRaw(r)
			if gerr != nil {
				revoked = gerr
				return false
			}
			return send(gated)
		})
		var err error
		switch {
		case revoked != nil:
			err = revoked
		case last.Error != nil:
			err = last.Error
		}
		spokePlanID := ""
		if err == nil && last.OK && req.Op == api.OpReconcilePlan {
			spokePlanID = planIDOf(last.Result)
		}
		if err == nil && local && def.ListFilter != nil && last.OK {
			filtered, ferr := d.filterRemoteList(ctx, caller, req, def, meta, params, last.Result, snap, scopeRes, grant)
			if ferr != nil {
				err = ferr
			} else {
				last.Result = filtered
			}
		}
		if spokePlanID != "" && (err != nil || planIDOf(last.Result) == "") {
			if derr := d.dropRemotePlan(ctx, req.NodeID, spokePlanID); derr != nil && err == nil {
				err = derr
			}
		}
		// Avoid redundant double-cropping when Spoke already projected with the
		// identical FieldSet and no Hub-side post-filtering mutated the payload.
		if err == nil && !guard.Fields().Equal(initialFields) {
			cropped, cerr := cropRaw(last.Result, guard.Fields())
			if cerr != nil {
				err = cerr
			} else {
				last.Result = cropped
			}
		}
		if aerr := d.result(ctx, intent, "", "", 0, err); aerr != nil && err == nil {
			err = aerr
		}
		if err != nil {
			send(api.Response{ID: req.ID, Error: module.APIError(err), RequestID: requestID})
			return
		}
		last.ID, last.RequestID, last.AuthzRevision = req.ID, requestID, guard.Revision()
		send(last)
		return
	}
	if reloaded, err := d.Reload(ctx, caller, req.Op, params, req.Params, grant.Resource.Revision); err != nil {
		_ = d.result(ctx, intent, "", "", 0, err)
		send(api.Response{ID: req.ID, Error: module.APIError(err), RequestID: requestID})
		return
	} else {
		grant.Resource = reloaded
	}
	if !local {
		var revoked error
		last, err := d.Daemon.Forward(ctx, caller, grant.Decision, grant.Resource.Revision, req, func(r api.Response) bool {
			r.ID, r.RequestID = req.ID, requestID
			if !r.OK || !r.More {
				return true
			}
			gated, gerr := guard.GateRaw(r)
			if gerr != nil {
				revoked = gerr
				return false
			}
			return send(gated)
		})
		switch {
		case revoked != nil:
			err = revoked
		case err == nil && last.Error != nil:
			err = last.Error
		}
		if err == nil {
			cropped, cerr := cropRaw(last.Result, guard.Fields())
			if cerr != nil {
				err = cerr
			} else {
				last.Result = cropped
			}
		}
		if aerr := d.result(ctx, intent, "", "", 0, err); aerr != nil && err == nil {
			err = aerr
		}
		if err != nil {
			send(api.Response{ID: req.ID, Error: module.APIError(err), RequestID: requestID})
			return
		}
		last.ID, last.RequestID, last.AuthzRevision = req.ID, requestID, guard.Revision()
		send(last)
		return
	}
	emit := func(res any) error {
		if err := guard.Recheck(); err != nil {
			return err
		}
		if def.StreamFilter != nil {
			keep, err := d.allowStreamItem(ctx, caller, req.NodeID, guard.snap, def, res)
			if err != nil {
				return err
			}
			if !keep {
				return nil
			}
		}
		if err := api.Ops[req.Op].Conforms(req.Op, res); err != nil {
			return err
		}
		raw, err := crop(res, guard.Fields())
		if err != nil {
			return err
		}
		r := api.Response{ID: req.ID, OK: true, Result: raw, RequestID: requestID, More: true, AuthzRevision: guard.Revision()}
		if !send(r) {
			return errors.New("client gone")
		}
		return nil
	}
	call := &module.Call{Ctx: module.WithNode(port.WithRequest(ctx, requestID), req.NodeID), Caller: caller, Grant: grant, RequestID: requestID, Params: params, Emit: emit, NodeID: req.NodeID}
	if next := module.InboundOf(ctx); next != nil && api.Ops[req.Op].Session {
		call.Recv = func() (api.SessionInput, error) {
			raw, err := next()
			if err != nil {
				return api.SessionInput{}, err
			}
			return api.ReadSessionInput(raw)
		}
	}
	var res any
	var err error
	if err = d.checkHostCap(def, call); err == nil {
		res, err = d.safe(def.Handler, call)
	}
	detail := ""
	if a, ok := res.(module.Audited); ok {
		res, detail = a.Result, a.Detail
	}
	localPlanID := ""
	if err == nil && req.Op == api.OpReconcilePlan {
		localPlanID = planIDOfValue(res)
	}
	if err == nil {
		err = api.Ops[req.Op].Conforms(req.Op, res)
	}
	if err == nil && def.ListFilter != nil {
		res, err = d.filterList(ctx, caller, req.NodeID, def, meta, params, res, snap, scopeRes, grant)
	}
	if localPlanID != "" && (err != nil || planIDOfValue(res) == "") && d.DropPlan != nil {
		d.DropPlan(localPlanID)
	}
	var raw json.RawMessage
	if err == nil {
		raw, err = crop(res, guard.Fields())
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
	last := api.Response{ID: req.ID, OK: true, Result: raw, RequestID: requestID, AuthzRevision: guard.Revision()}
	if def.Effect == module.Write {
		if n, err := d.PDP.Revision(ctx); err == nil {
			last.AuthzRevision = n
		}
	}
	send(last)
}

// checkHostCap enforces an operation's declarative OpDef.HostCap gate against
// the live host-capability probe on this execution node.
func (d *Dispatcher) checkHostCap(def module.OpDef, call *module.Call) error {
	if def.HostCap == nil {
		return nil
	}
	kind, err := def.HostCap(call.Ctx, call)
	if err != nil {
		return err
	}
	if kind == "" {
		return nil
	}
	if d.HostCaps == nil {
		return fault.New(fault.Internal, "host capabilities source is not wired")
	}
	snap, err := d.HostCaps.HostCapabilities(call.Ctx)
	if err != nil {
		return err
	}
	return hostcap.DefaultCatalog().RequireReady(snap, kind)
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
	}
	if _, aerr := d.Audit.Append(context.WithoutCancel(ctx), r); aerr != nil {
		return api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), "the operation ran but its audit result could not be written")
	}
	return nil
}

func (d *Dispatcher) filterRemoteList(ctx context.Context, caller module.Caller, req api.Request, def module.OpDef, meta api.OpMeta, params any, raw json.RawMessage, snap authz.Snapshot, scopeRes module.Resource, grant module.Grant) (json.RawMessage, error) {
	spec := api.Ops[req.Op]
	if spec.Result == nil {
		return raw, api.ErrorText(api.CodeInternal, api.Detail("err.detail.ctl.s_has_no_result_type", "value", fmt.Sprint(req.Op)), fmt.Sprintf("%s has no result type", req.Op))
	}
	ptr := reflect.New(spec.Result)
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, ptr.Interface()); err != nil {
			return nil, api.ErrorText(api.CodeInternal, api.Detail("err.detail.ctl.decode_s_v", "op", fmt.Sprint(req.Op), "other", fmt.Sprint(err)), fmt.Sprintf("decode %s: %v", req.Op, err))
		}
	}
	filtered, err := d.filterList(ctx, caller, req.NodeID, def, meta, params, ptr.Elem().Interface(), snap, scopeRes, grant)
	if err != nil {
		return nil, err
	}
	out, err := json.Marshal(filtered)
	if err != nil {
		return nil, api.ErrorText(api.CodeInternal, api.Detail("err.detail.ctl.encode_s_v", "op", fmt.Sprint(req.Op), "other", fmt.Sprint(err)), fmt.Sprintf("encode %s: %v", req.Op, err))
	}
	return out, nil
}

func (d *Dispatcher) runRemoteSession(ctx context.Context, caller module.Caller, requestID string, req api.Request, meta api.OpMeta, snap authz.Snapshot, grant module.Grant, intent audit.Record, send func(api.Response) bool) {
	guard := d.newStreamGuard(ctx, caller, req, meta, snap, nil, grant)
	fwd := api.Request{ID: req.ID, Op: req.Op, Params: req.Params, NodeID: req.NodeID, Acting: actingControl(caller, grant.Decision, grant.Resource.Revision)}
	st, err := d.Node.OpenSession(ctx, req.NodeID, fwd)
	if err != nil {
		_ = d.result(ctx, intent, "", "", 0, err)
		send(api.Response{ID: req.ID, Error: module.APIError(err), RequestID: requestID})
		return
	}
	defer st.Close()
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if next := module.InboundOf(ctx); next != nil {
		go func() {
			defer cancel()
			for {
				raw, err := next()
				if err != nil {
					return
				}
				var inReq api.Request
				if err := api.DecodeStrict(raw, &inReq); err != nil {
					return
				}
				if api.WriteFrame(st, inReq) != nil {
					return
				}
			}
		}()
	}
	var last api.Response
	for {
		raw, err := api.ReadFrame(st)
		if err != nil {
			last = api.Response{ID: req.ID, Error: api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.ctl.read_session_from_s_v", "node", fmt.Sprint(req.NodeID), "other", fmt.Sprint(err)), fmt.Sprintf("read session from %s: %v", req.NodeID, err))}
			break
		}
		var resp api.Response
		if err := json.Unmarshal(raw, &resp); err != nil {
			last = api.Response{ID: req.ID, Error: api.ErrorText(api.CodeInternal, api.Detail("err.detail.ctl.decode_session_from_s_v", "node", fmt.Sprint(req.NodeID), "other", fmt.Sprint(err)), fmt.Sprintf("decode session from %s: %v", req.NodeID, err))}
			break
		}
		resp.ID, resp.RequestID = req.ID, requestID
		if resp.OK {
			gated, gerr := guard.GateRaw(resp)
			if gerr != nil {
				last = api.Response{ID: req.ID, Error: module.APIError(gerr), RequestID: requestID}
				send(last)
				break
			}
			resp = gated
		}
		last = resp
		if !send(resp) || !resp.More {
			break
		}
	}
	var runErr error
	if last.Error != nil {
		runErr = last.Error
	}
	if aerr := d.result(context.WithoutCancel(sctx), intent, "", "", 0, runErr); aerr != nil && runErr == nil {
		runErr = aerr
	}
	if runErr != nil && last.Error == nil {
		send(api.Response{ID: req.ID, Error: module.APIError(runErr), RequestID: requestID})
	}
}

// denied is the wire error of a refused decision. The English detail stays
// in Error() for logs and audit.
func denied(op api.Op, user string, dec module.Decision) *api.Error {
	text := api.Detail("err.detail.host.op_denied", "op", fmt.Sprint(op))
	switch dec.ReasonCode {
	case authz.ReasonAccountDisabled:
		text = api.Detail("err.detail.identity.account_disabled", "name", user)
	case authz.ReasonAccountDeleted:
		text = api.Detail("err.detail.identity.account_deleted", "name", user)
	case authz.ReasonAuthzUnavailable:
		text = api.Detail("err.detail.host.authz_unavailable")
	case authz.ReasonNoAccount:
		text = api.Detail("err.detail.http.not_signed_in")
	}
	return api.ErrorText(api.CodeDenied, text, fmt.Sprintf("%s: %s", op, dec.Detail))
}
