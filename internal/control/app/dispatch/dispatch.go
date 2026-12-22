// Package dispatch is the control plane's single exit for every request:
// decode strictly, decide authorization once, write the audit intent
// (refusing the request when it cannot be written), run the handler (or
// forward the request to the host agent with the grant) and write the audit
// result.
package dispatch

import (
	"fmt"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"reflect"
	"runtime/debug"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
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

// PDP is the single Policy Decision Point (control/app/authz).
type PDP interface {
	Revision(ctx context.Context) (int64, error)
	Snapshot(ctx context.Context, c module.Caller) authz.Snapshot
	StillValid(ctx context.Context, snap authz.Snapshot, caller module.Caller, req authz.DecideRequest) (authz.Snapshot, policy.Decision, bool, error)
}

// Daemon is the link to the host agent for the operations the control plane
// does not own (api/forward.go).
type Daemon interface {
	// Describe asks for the class label of op and the facts of its target.
	Describe(ctx context.Context, caller module.Caller, op api.Op, params json.RawMessage) (policy.OpMeta, policy.Resource, error)
	// Forward sends the request for caller under grant and passes every
	// response to send; it returns the last one.
	Forward(ctx context.Context, caller module.Caller, grant policy.Decision, revision int64, req api.Request, send func(api.Response) bool) (api.Response, error)
	// OpMetas returns the orthogonal authorization metadata of every host agent op.
	OpMetas(ctx context.Context) (map[string]policy.OpMeta, error)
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
	LocalID() string
	ForwardOp(ctx context.Context, nodeID string, req api.Request, send func(api.Response) bool) api.Response
	OpenSession(ctx context.Context, nodeID string, req api.Request) (net.Conn, error)
}

// Dispatcher is the control plane's Policy Enforcement Point (PEP).
type Dispatcher struct {
	Ops      map[api.Op]module.OpDef
	PDP      PDP
	Audit    Auditor
	Daemon   Daemon
	Services Services
	Node     NodeForwarder
	// WebReadOnly refuses every write that comes in over the web.
	WebReadOnly bool
	// Contract is the fingerprint of the API contract this build speaks.
	Contract string
	Log      *slog.Logger
}

// describe asks the host agent for the op metadata and target of a forwarded
// operation; a service target gets its facts from the service records.
func (d *Dispatcher) describe(ctx context.Context, caller module.Caller, nodeID string, op api.Op, raw json.RawMessage) (policy.OpMeta, policy.Resource, error) {
	if d.isRemoteNode(op, nodeID) {
		return d.remoteFacts(ctx, caller, nodeID, op, raw)
	}
	meta, res, err := d.Daemon.Describe(ctx, caller, op, raw)
	if err != nil {
		return meta, res, err
	}
	if res.Kind != policy.Service || res.Name == "" || d.Services == nil {
		return meta, res, nil
	}
	facts, err := d.Services.Resource(ctx, res.Name)
	if err != nil {
		return meta, res, err
	}
	res.Revision, res.AttrSets = facts.Revision, facts.AttrSets
	if res.Name != "" && len(res.AttrSets) == 0 {
		return meta, res, api.ErrorText(api.CodeDenied, api.Detail("err.detail.ctl.service_s_no_facts_to_authorize_against", "value", fmt.Sprint(res.Name)), fmt.Sprintf("service %s: no facts to authorize against", res.Name))
	}
	return meta, res, nil
}

func (d *Dispatcher) remoteNode(nodeID string) bool {
	return nodeID != "" && d.Node != nil && !d.Node.IsLocal(nodeID)
}

func (d *Dispatcher) isRemoteNode(op api.Op, nodeID string) bool {
	return op.NodeLocal() && d.remoteNode(nodeID)
}

func actingOf(c module.Caller) *api.Acting {
	if c.User == "" {
		return nil
	}
	return &api.Acting{Account: c.User, UID: c.UID, Host: c.Host, Via: c.Via}
}

func callerOfActing(a api.Acting) module.Caller {
	return module.Caller{User: a.Account, UID: a.UID, Host: a.Host, Via: a.Via}
}

func tunnelOp(op api.Op) bool {
	return op.NodeLocal() || op == api.OpNodeDescribe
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

// Rule returns the web confirmation tier and whether op is a write.
func (d *Dispatcher) Rule(op api.Op) (api.Confirm, bool) { return d.rule(op) }

// LocalOp returns the registered local OpDef for op, if any.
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
func (d *Dispatcher) Facts(ctx context.Context, caller module.Caller, nodeID string, op api.Op, params any, raw json.RawMessage) (policy.OpMeta, policy.Resource, error) {
	return d.target(ctx, caller, nodeID, op, params, raw)
}

// Target resolves OpMeta and Resource facts for op.
func (d *Dispatcher) Target(ctx context.Context, caller module.Caller, nodeID string, op api.Op, params any, raw json.RawMessage) (policy.OpMeta, policy.Resource, error) {
	return d.target(ctx, caller, nodeID, op, params, raw)
}

// Bare returns the OpMeta and kind-level Resource for op with zero params.
func (d *Dispatcher) Bare(ctx context.Context, caller module.Caller, nodeID string, op api.Op) (policy.OpMeta, policy.Resource, error) {
	spec := api.Ops[op]
	if def, local := d.Ops[op]; local {
		if d.isRemoteNode(op, nodeID) {
			return d.target(ctx, caller, nodeID, op, spec.New(), json.RawMessage("{}"))
		}
		res, err := def.Resource(ctx, caller, spec.New())
		return def.Meta, res, err
	}
	metas, err := d.daemonOrRemoteMetas(ctx, caller, nodeID)
	if err != nil {
		return policy.OpMeta{}, policy.Resource{}, err
	}
	meta, ok := metas[string(op)]
	if !ok {
		meta = policy.OpMeta{Mode: policy.ModeInternal}
	}
	return meta, policy.KindResource(string(spec.Resource.Of())), nil
}

func (d *Dispatcher) daemonOrRemoteMetas(ctx context.Context, caller module.Caller, nodeID string) (map[string]policy.OpMeta, error) {
	if d.remoteNode(nodeID) {
		return d.RemoteMetas(ctx, caller, nodeID)
	}
	if d.Daemon == nil {
		return nil, nil
	}
	return d.Daemon.OpMetas(ctx)
}

func (d *Dispatcher) target(ctx context.Context, caller module.Caller, nodeID string, op api.Op, params any, raw json.RawMessage) (policy.OpMeta, policy.Resource, error) {
	if d.isRemoteNode(op, nodeID) {
		return d.remoteFacts(ctx, caller, nodeID, op, raw)
	}
	if def, ok := d.Ops[op]; ok {
		res, err := def.Resource(ctx, caller, params)
		return def.Meta, res, err
	}
	if d.Daemon == nil {
		return policy.OpMeta{}, policy.Resource{}, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.host.unknown_op", "op", fmt.Sprint(op)), fmt.Sprintf("unknown operation %s", op))
	}
	return d.describe(ctx, caller, nodeID, op, raw)
}

func (d *Dispatcher) remoteFacts(ctx context.Context, caller module.Caller, nodeID string, op api.Op, raw json.RawMessage) (policy.OpMeta, policy.Resource, error) {
	if d.Node == nil {
		return policy.OpMeta{}, policy.Resource{}, api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.node.offline", "node", fmt.Sprint(nodeID)), fmt.Sprintf("node %s is offline", nodeID))
	}
	if len(raw) == 0 {
		raw = json.RawMessage("{}")
	}
	body, err := json.Marshal(api.NodeDescribeParams{Op: op, Params: raw})
	if err != nil {
		return policy.OpMeta{}, policy.Resource{}, err
	}
	resp := d.Node.ForwardOp(ctx, nodeID, api.Request{ID: "describe", Op: api.OpNodeDescribe, Params: body, Acting: actingOf(caller)}, nil)
	if resp.Error != nil {
		return policy.OpMeta{}, policy.Resource{}, resp.Error
	}
	var out api.NodeDescribeResult
	if err := json.Unmarshal(resp.Result, &out); err != nil {
		return policy.OpMeta{}, policy.Resource{}, api.ErrorText(api.CodeInternal, api.Detail("err.detail.ctl.decode_facts_from_s_v", "value", fmt.Sprint(nodeID), "value2", fmt.Sprint(err)), fmt.Sprintf("decode facts from %s: %v", nodeID, err))
	}
	return d.FactsOf(nodeID, op, out)
}

// RemoteDescribeMany queries a remote node for multiple operations in one RPC.
func (d *Dispatcher) RemoteDescribeMany(ctx context.Context, caller module.Caller, nodeID string, asks []api.NodeDescribeAsk) (map[api.Op]api.NodeDescribeResult, error) {
	items, err := d.remoteDescribeManySlice(ctx, caller, nodeID, asks)
	if err != nil {
		return nil, err
	}
	got := make(map[api.Op]api.NodeDescribeResult, len(asks))
	for i, ask := range asks {
		got[ask.Op] = items[i]
	}
	return got, nil
}

func (d *Dispatcher) remoteDescribeManySlice(ctx context.Context, caller module.Caller, nodeID string, asks []api.NodeDescribeAsk) ([]api.NodeDescribeResult, error) {
	if d.Node == nil {
		return nil, api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.node.offline", "node", fmt.Sprint(nodeID)), fmt.Sprintf("node %s is offline", nodeID))
	}
	body, err := json.Marshal(api.NodeDescribeParams{Many: asks})
	if err != nil {
		return nil, err
	}
	resp := d.Node.ForwardOp(ctx, nodeID, api.Request{ID: "describe", Op: api.OpNodeDescribe, Params: body, Acting: actingOf(caller)}, nil)
	if resp.Error != nil {
		return nil, resp.Error
	}
	var out api.NodeDescribeResult
	if err := json.Unmarshal(resp.Result, &out); err != nil {
		return nil, api.ErrorText(api.CodeInternal, api.Detail("err.detail.ctl.decode_facts_from_s_v", "value", fmt.Sprint(nodeID), "value2", fmt.Sprint(err)), fmt.Sprintf("decode facts from %s: %v", nodeID, err))
	}
	if len(out.Many) != len(asks) {
		return nil, api.ErrorText(api.CodeInternal, api.Detail("err.detail.ctl.node_s_described_d_operations_want_d", "value", fmt.Sprint(nodeID), "value2", fmt.Sprint(len(out.Many)), "value3", fmt.Sprint(len(asks))), fmt.Sprintf("node %s described %d operations, want %d", nodeID, len(out.Many), len(asks)))
	}
	return out.Many, nil
}

// FactsOf converts a NodeDescribeResult into control-plane OpMeta and Resource.
func (d *Dispatcher) FactsOf(nodeID string, op api.Op, out api.NodeDescribeResult) (policy.OpMeta, policy.Resource, error) {
	mode, ok := policy.ParseAuthMode(out.Meta.Mode)
	if !ok {
		return policy.OpMeta{}, policy.Resource{}, api.ErrorText(api.CodeInternal, api.Detail("err.detail.ctl.node_s_described_s_with_mode_q", "value", fmt.Sprint(nodeID), "value2", fmt.Sprint(op), "value3", fmt.Sprint(out.Meta.Mode)), fmt.Sprintf("node %s described %s with mode %q", nodeID, op, out.Meta.Mode))
	}
	meta := policy.OpMeta{Mode: mode, OwnerRelation: out.Meta.OwnerRelation, ExplicitOnly: out.Meta.ExplicitOnly}
	res := policy.Resource{Kind: out.Kind, Name: out.Name, Owner: out.Owner, HostOwner: out.HostOwner, Revision: out.Revision, AttrSets: out.AttrSets}
	if res.Name != "" && res.Kind == policy.Service && len(res.AttrSets) == 0 {
		return meta, res, api.ErrorText(api.CodeDenied, api.Detail("err.detail.ctl.service_s_no_facts_to_authorize_against", "value", fmt.Sprint(res.Name)), fmt.Sprintf("service %s: no facts to authorize against", res.Name))
	}
	return meta, res, nil
}

// RemoteMetas fetches operation metadata from a remote node in one RPC.
func (d *Dispatcher) RemoteMetas(ctx context.Context, caller module.Caller, nodeID string) (map[string]policy.OpMeta, error) {
	resp := d.Node.ForwardOp(ctx, nodeID, api.Request{ID: "classes", Op: api.OpStateClasses, Params: json.RawMessage("{}"), Acting: actingOf(caller)}, nil)
	if resp.Error != nil {
		return nil, resp.Error
	}
	var out api.ClassesResult
	if err := json.Unmarshal(resp.Result, &out); err != nil {
		return nil, api.ErrorText(api.CodeInternal, api.Detail("err.detail.ctl.decode_classes_from_s_v", "value", fmt.Sprint(nodeID), "value2", fmt.Sprint(err)), fmt.Sprintf("decode classes from %s: %v", nodeID, err))
	}
	metas := make(map[string]policy.OpMeta, len(out.Classes))
	for op, wire := range out.Classes {
		mode, ok := policy.ParseAuthMode(wire.Mode)
		if !ok {
			return nil, api.ErrorText(api.CodeInternal, api.Detail("err.detail.ctl.node_s_described_s_with_mode_q", "value", fmt.Sprint(nodeID), "value2", fmt.Sprint(op), "value3", fmt.Sprint(wire.Mode)), fmt.Sprintf("node %s described %s with mode %q", nodeID, op, wire.Mode))
		}
		metas[op] = policy.OpMeta{Mode: mode, OwnerRelation: wire.OwnerRelation, ExplicitOnly: wire.ExplicitOnly}
	}
	return metas, nil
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
	execCaller := caller
	tunneled := caller.Internal() == module.NodeTunnelPrincipal
	var params any
	var meta policy.OpMeta
	var res policy.Resource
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
	default:
		params = spec.New()
		if err := api.DecodeStrict(req.Params, params); err != nil {
			intent.Decision, decideErr = "invalid", err
			break
		}
		var tierOf api.Confirm
		tierOf, write = d.rule(req.Op)
		tier, confirm := tierOf.String(), tierOf.Token(req.Op)
		if req.Op == api.OpNodeDescribe && !tunneled {
			intent.Decision, intent.Rule, intent.ReasonCode, intent.Detail = "deny", "builtin/deny", policy.ReasonInternalOp, "node.describe is internal"
			decideErr = api.ErrorText(api.CodeDenied, api.Detail("err.detail.ctl.s_internal", "value", fmt.Sprint(req.Op)), fmt.Sprintf("%s: internal", req.Op))
			break
		}
		if tunneled && !tunnelOp(req.Op) {
			intent.Decision, intent.Rule, intent.ReasonCode, intent.Detail = "deny", "builtin/deny", policy.ReasonInternalOp, "the node tunnel may not run "+string(req.Op)
			decideErr = api.ErrorText(api.CodeDenied, api.Detail("err.detail.ctl.s_the_node_tunnel_may_not_run_this", "value", fmt.Sprint(req.Op)), fmt.Sprintf("%s: the node tunnel may not run this operation", req.Op))
			break
		}
		factCaller := caller
		if tunneled && req.Acting != nil {
			execCaller = callerOfActing(*req.Acting)
			factCaller = execCaller
		}
		var err error
		meta, res, err = d.target(ctx, factCaller, req.NodeID, req.Op, params, req.Params)
		if err != nil {
			intent.Decision, decideErr = "invalid", err
			break
		}
		intent.Target = res.Target()
		var dec policy.Decision
		if tunneled {
			dec = policy.Decision{Allow: true, Rule: "internal/" + module.NodeTunnelPrincipal, Detail: module.NodeTunnelPrincipal + " runs " + string(req.Op), ReasonCode: policy.ReasonRole, Roles: []string{}, Fields: policy.AllFields()}
		} else {
			snap, dec = d.decide(ctx, caller, req.Op, meta, res, req.NodeID)
		}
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
				d.run(ctx, execCaller, requestID, req, def, local, meta, snap, params, grant, intent, tunneled, send)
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
	meta policy.OpMeta, snap authz.Snapshot, params any, grant module.Grant, intent audit.Record, tunneled bool, send func(api.Response) bool) {
	rev := grant.Decision.Revision
	// still re-decides a stream whenever either authz_revision moved OR a
	// temporary grant transition timestamp was reached.
	still := func() error {
		if tunneled {
			return nil
		}
		nextSnap, dec, changed, err := d.PDP.StillValid(ctx, snap, caller, d.decideReq(req.Op, meta, grant.Resource, req.NodeID))
		if err != nil {
			return err
		}
		snap = nextSnap
		if changed {
			grant.Decision = dec
			rev = dec.Revision
		}
		return nil
	}
	if d.isRemoteNode(req.Op, req.NodeID) {
		if api.Ops[req.Op].Session {
			d.runRemoteSession(ctx, caller, requestID, req, meta, snap, grant, intent, send)
			return
		}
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
			cropped, cerr := cropRaw(r.Result, grant.Decision.Fields)
			if cerr != nil {
				revoked = cerr
				return false
			}
			r.AuthzRevision = rev
			r.Result = cropped
			return send(r)
		})
		var err error
		switch {
		case revoked != nil:
			err = revoked
		case last.Error != nil:
			err = last.Error
		}
		if err == nil && local && def.Items != nil && last.OK {
			filtered, ferr := d.filterRemoteList(ctx, caller, req, def, meta, last.Result, grant)
			if ferr != nil {
				err = ferr
			} else {
				last.Result = filtered
			}
		}
		if err == nil {
			cropped, cerr := cropRaw(last.Result, grant.Decision.Fields)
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
			cropped, cerr := cropRaw(r.Result, grant.Decision.Fields)
			if cerr != nil {
				revoked = cerr
				return false
			}
			r.AuthzRevision = rev
			r.Result = cropped
			return send(r)
		})
		switch {
		case revoked != nil:
			err = revoked
		case err == nil && last.Error != nil:
			err = last.Error
		}
		if err == nil {
			cropped, cerr := cropRaw(last.Result, grant.Decision.Fields)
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
		raw, err := crop(res, grant.Decision.Fields)
		if err != nil {
			return err
		}
		r := api.Response{ID: req.ID, OK: true, Result: raw, RequestID: requestID, More: true, AuthzRevision: rev}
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
	if err == nil && !tunneled {
		res, err = d.filterList(ctx, caller, req.NodeID, def, meta, res, grant)
	}
	var raw json.RawMessage
	if err == nil {
		raw, err = crop(res, grant.Decision.Fields)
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
	last := api.Response{ID: req.ID, OK: true, Result: raw, RequestID: requestID, AuthzRevision: rev}
	if def.Effect == module.Write {
		if n, err := d.PDP.Revision(ctx); err == nil {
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
	}
	if _, aerr := d.Audit.Append(context.WithoutCancel(ctx), r); aerr != nil {
		return api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), "the operation ran but its audit result could not be written")
	}
	return nil
}

func (d *Dispatcher) filterRemoteList(ctx context.Context, caller module.Caller, req api.Request, def module.OpDef, meta policy.OpMeta, raw json.RawMessage, grant module.Grant) (json.RawMessage, error) {
	spec := api.Ops[req.Op]
	if spec.Result == nil {
		return raw, api.ErrorText(api.CodeInternal, api.Detail("err.detail.ctl.s_has_no_result_type", "value", fmt.Sprint(req.Op)), fmt.Sprintf("%s has no result type", req.Op))
	}
	ptr := reflect.New(spec.Result)
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, ptr.Interface()); err != nil {
			return nil, api.ErrorText(api.CodeInternal, api.Detail("err.detail.ctl.decode_s_v", "value", fmt.Sprint(req.Op), "value2", fmt.Sprint(err)), fmt.Sprintf("decode %s: %v", req.Op, err))
		}
	}
	filtered, err := d.filterList(ctx, caller, req.NodeID, def, meta, ptr.Elem().Interface(), grant)
	if err != nil {
		return nil, err
	}
	out, err := json.Marshal(filtered)
	if err != nil {
		return nil, api.ErrorText(api.CodeInternal, api.Detail("err.detail.ctl.encode_s_v", "value", fmt.Sprint(req.Op), "value2", fmt.Sprint(err)), fmt.Sprintf("encode %s: %v", req.Op, err))
	}
	return out, nil
}

func (d *Dispatcher) runRemoteSession(ctx context.Context, caller module.Caller, requestID string, req api.Request, meta policy.OpMeta, snap authz.Snapshot, grant module.Grant, intent audit.Record, send func(api.Response) bool) {
	rev := grant.Decision.Revision
	still := func() error {
		nextSnap, dec, changed, err := d.PDP.StillValid(ctx, snap, caller, d.decideReq(req.Op, meta, grant.Resource, req.NodeID))
		if err != nil {
			return err
		}
		snap = nextSnap
		if changed {
			grant.Decision = dec
			rev = dec.Revision
		}
		return nil
	}
	fwd := api.Request{ID: req.ID, Op: req.Op, Params: req.Params, Acting: actingOf(caller)}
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
			last = api.Response{ID: req.ID, Error: api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.ctl.read_session_from_s_v", "value", fmt.Sprint(req.NodeID), "value2", fmt.Sprint(err)), fmt.Sprintf("read session from %s: %v", req.NodeID, err))}
			break
		}
		var resp api.Response
		if err := json.Unmarshal(raw, &resp); err != nil {
			last = api.Response{ID: req.ID, Error: api.ErrorText(api.CodeInternal, api.Detail("err.detail.ctl.decode_session_from_s_v", "value", fmt.Sprint(req.NodeID), "value2", fmt.Sprint(err)), fmt.Sprintf("decode session from %s: %v", req.NodeID, err))}
			break
		}
		resp.ID, resp.RequestID = req.ID, requestID
		if resp.OK && resp.More {
			if revoked := still(); revoked != nil {
				last = api.Response{ID: req.ID, Error: module.APIError(revoked), RequestID: requestID}
				break
			}
			cropped, cerr := cropRaw(resp.Result, grant.Decision.Fields)
			if cerr != nil {
				last = api.Response{ID: req.ID, Error: module.APIError(cerr), RequestID: requestID}
				break
			}
			resp.AuthzRevision = rev
			resp.Result = cropped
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
