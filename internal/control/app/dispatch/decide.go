package dispatch

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
)

// Decision is the outcome of Decide: the authorization, the class and
// resource it was made on, any precomputed Hub follow-up verdicts, and
// the snapshot still() and list filtering reuse.
type Decision struct {
	Snap     authz.Snapshot
	Decision policy.Decision
	Meta     policy.OpMeta
	Resource policy.Resource
	Hub      module.HubDecision
	Trace    []policy.Step
	NodeID   string
}

// MetaOf returns the authorization metadata of op: the control-plane
// operation table for Control() ops, api.Spec.Meta for daemon ops.
func (d *Dispatcher) MetaOf(op api.Op) (policy.OpMeta, error) {
	if def, ok := d.Ops[op]; ok {
		return def.Meta, nil
	}
	spec, ok := api.Ops[op]
	if !ok {
		return policy.OpMeta{}, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.host.unknown_op", "op", fmt.Sprint(op)), fmt.Sprintf("unknown operation %s", op))
	}
	if spec.Meta.Mode == "" {
		return policy.OpMeta{}, api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), fmt.Sprintf("operation %s has no authorization metadata in the contract", op))
	}
	meta, ok := module.OpMetaOf(spec.Meta)
	if !ok {
		return policy.OpMeta{}, api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), fmt.Sprintf("operation %s has invalid authorization metadata %q in the contract", op, spec.Meta.Mode))
	}
	return meta, nil
}

func describedOf(op api.Op, res policy.Resource) api.NodeDescribed {
	out := api.NodeDescribed{Kind: res.Kind, Name: res.Name, Owner: res.Owner, Revision: res.Revision}
	switch {
	case (op == api.OpServiceCreate || op == api.OpServiceUpdate) && len(res.AttrSets) == 2:
		out.Service, out.Proposed = res.AttrSets[0], res.AttrSets[1]
	case op == api.OpReconcilePlan || op == api.OpReconcileStatus || op == api.OpReconcileApply:
		if len(res.AttrSets) > 0 {
			out.Services = res.AttrSets
		}
	case len(res.AttrSets) > 1:
		out.Services = res.AttrSets
	case len(res.AttrSets) == 1 && res.Kind == policy.Service:
		out.Service = res.AttrSets[0]
	}
	return out
}

func resourceOfDescribed(out api.NodeDescribed) policy.Resource {
	if out.Kind == policy.Service && out.Name == "" {
		// Preserve empty AttrSets for unnamed scoped ops (0 reconciled/drifted services).
		res := policy.Resource{Kind: out.Kind, Owner: out.Owner, Revision: out.Revision}
		res.BindServiceAttrs(out.Service, out.Proposed, out.Services)
		return res
	}
	res := policy.NamedResource(out.Kind, out.Name)
	res.Owner = out.Owner
	res.Revision = out.Revision
	res.BindServiceAttrs(out.Service, out.Proposed, out.Services)
	if out.Kind != "" && out.Kind != policy.None && len(res.AttrSets) == 0 {
		res = policy.KindResource(out.Kind)
		res.Name, res.Owner, res.Revision = out.Name, out.Owner, out.Revision
		if out.Name != "" {
			res = policy.NamedResource(out.Kind, out.Name)
			res.Owner, res.Revision = out.Owner, out.Revision
		}
	}
	return res
}

// LoadLocal loads the facts of op in this process: control-plane ops
// through def.Resource, daemon ops through the local Daemon.Describe,
// then service facts from this node's records.
func (d *Dispatcher) LoadLocal(ctx context.Context, caller module.Caller, op api.Op, params any, raw json.RawMessage) (policy.OpMeta, policy.Resource, error) {
	meta, err := d.MetaOf(op)
	if err != nil {
		return policy.OpMeta{}, policy.Resource{}, err
	}
	if def, ok := d.Ops[op]; ok {
		res, err := def.Resource(ctx, caller, params)
		return meta, res, err
	}
	if d.Daemon == nil {
		return meta, policy.Resource{}, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.host.unknown_op", "op", fmt.Sprint(op)), fmt.Sprintf("unknown operation %s", op))
	}
	res, err := d.Daemon.Describe(ctx, caller, op, raw)
	if err != nil {
		return meta, res, err
	}
	// Authorization class comes exclusively from the contract table.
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

func (d *Dispatcher) describeRemote(ctx context.Context, nodeID string, op api.Op, raw json.RawMessage) (api.NodeDescribed, error) {
	if d.Node == nil {
		return api.NodeDescribed{}, api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.node.offline", "node", fmt.Sprint(nodeID)), fmt.Sprintf("node %s is offline", nodeID))
	}
	if len(raw) == 0 {
		raw = json.RawMessage("{}")
	}
	return d.Node.Describe(ctx, nodeID, api.NodeDescribeParams{Op: op, Params: raw})
}

func (d *Dispatcher) factsOfDescribed(op api.Op, out api.NodeDescribed) (policy.OpMeta, policy.Resource, error) {
	meta, err := d.MetaOf(op)
	if err != nil {
		return policy.OpMeta{}, policy.Resource{}, err
	}
	res := resourceOfDescribed(out)
	if res.Name != "" && res.Kind == policy.Service && len(res.AttrSets) == 0 {
		return meta, res, api.ErrorText(api.CodeDenied, api.Detail("err.detail.ctl.service_s_no_facts_to_authorize_against", "value", fmt.Sprint(res.Name)), fmt.Sprintf("service %s: no facts to authorize against", res.Name))
	}
	return meta, res, nil
}

// loadFacts loads the real resource of op without authorizing. Hub-global
// ops ignore the remote-execution meaning of nodeID. A NodeLocal remote
// target is described over StreamDescribe; otherwise facts load in this
// process.
func (d *Dispatcher) loadFacts(ctx context.Context, caller module.Caller, nodeID, opName string, params any, raw json.RawMessage) (policy.OpMeta, policy.Resource, string, error) {
	op := api.Op(opName)
	execNode := nodeID
	if !op.NodeLocal() {
		execNode = ""
	}
	if d.isRemoteNode(op, execNode) {
		out, err := d.describeRemote(ctx, execNode, op, raw)
		if err != nil {
			return policy.OpMeta{}, policy.Resource{}, execNode, err
		}
		meta, res, err := d.factsOfDescribed(op, out)
		return meta, res, execNode, err
	}
	if params == nil {
		spec, ok := api.Ops[op]
		if !ok {
			return policy.OpMeta{}, policy.Resource{}, execNode, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.host.unknown_op", "op", fmt.Sprint(op)), fmt.Sprintf("unknown operation %s", op))
		}
		params = spec.New()
		if len(raw) > 0 {
			if err := api.DecodeStrict(raw, params); err != nil {
				return policy.OpMeta{}, policy.Resource{}, execNode, err
			}
		}
	}
	meta, res, err := d.LoadLocal(ctx, caller, op, params, raw)
	return meta, res, execNode, err
}

// Decide is the single authorization exit: it loads the target facts once
// (in-process or over one StreamDescribe), evaluates the outer decision,
// and when allowed runs follow-up authorization (show/apply/adopt) on the
// same PDP snapshot and loaded facts with no second describe.
func (d *Dispatcher) Decide(ctx context.Context, caller module.Caller, nodeID, opName string, params any, raw json.RawMessage) (Decision, error) {
	op := api.Op(opName)
	if params == nil {
		spec, ok := api.Ops[op]
		if !ok {
			return Decision{}, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.host.unknown_op", "op", fmt.Sprint(op)), fmt.Sprintf("unknown operation %s", op))
		}
		params = spec.New()
		if len(raw) > 0 {
			if err := api.DecodeStrict(raw, params); err != nil {
				return Decision{}, err
			}
		}
	}
	meta, res, execNode, err := d.loadFacts(ctx, caller, nodeID, opName, params, raw)
	if err != nil {
		return Decision{}, err
	}
	snap, dec, trace := d.authorize(ctx, caller, op, meta, res, execNode)
	var hub module.HubDecision
	if dec.Allow {
		hub, err = d.followUp(snap, op, params, res, execNode)
		if err != nil {
			return Decision{}, err
		}
	}
	return Decision{Snap: snap, Decision: dec, Meta: meta, Resource: res, Hub: hub, Trace: trace, NodeID: execNode}, nil
}

// DecideBare authorizes op on no particular resource (capabilities and bare
// access.check / access.explain). OwnerRelation control-plane ops resolve
// their zero-params resource so self-defaulted own-resource ops (such as
// access.explain, identity.session.list, identity.token.list) agree with
// Dispatch.
func (d *Dispatcher) DecideBare(ctx context.Context, caller module.Caller, nodeID string, op api.Op) (Decision, error) {
	execNode := nodeID
	if !op.NodeLocal() {
		execNode = ""
	}
	meta, err := d.MetaOf(op)
	if err != nil {
		return Decision{}, err
	}
	spec := api.Ops[op]
	res := policy.KindResource(string(spec.Resource.Of()))
	if def, ok := d.Ops[op]; ok && meta.OwnerRelation && !d.isRemoteNode(op, execNode) {
		res, err = def.Resource(ctx, caller, spec.New())
		if err != nil {
			return Decision{}, err
		}
	}
	snap, dec, trace := d.authorize(ctx, caller, op, meta, res, execNode)
	return Decision{Snap: snap, Decision: dec, Meta: meta, Resource: res, Trace: trace, NodeID: execNode}, nil
}

func (d *Dispatcher) authorize(ctx context.Context, caller module.Caller, op api.Op, meta policy.OpMeta, res policy.Resource, nodeID string) (authz.Snapshot, policy.Decision, []policy.Step) {
	snap := d.PDP.Snapshot(ctx, caller)
	dec, trace := snap.Decide(d.decideReq(op, meta, res, nodeID))
	return snap, dec, trace
}

// DecideAsk is Decide for access queries: decision, resource and trace.
func (d *Dispatcher) DecideAsk(ctx context.Context, caller module.Caller, nodeID, opName string, params any, raw json.RawMessage) (policy.Decision, policy.Resource, []policy.Step, error) {
	got, err := d.Decide(ctx, caller, nodeID, opName, params, raw)
	return got.Decision, got.Resource, got.Trace, err
}

// DecideBareAsk is DecideBare for access.capabilities and bare access.check / access.explain.
func (d *Dispatcher) DecideBareAsk(ctx context.Context, caller module.Caller, nodeID string, op api.Op) (policy.Decision, policy.Resource, []policy.Step, error) {
	got, err := d.DecideBare(ctx, caller, nodeID, op)
	return got.Decision, got.Resource, got.Trace, err
}

// Reload stamps the describe-time revision onto a freshly loaded local resource.
func (d *Dispatcher) Reload(ctx context.Context, caller module.Caller, op api.Op, params any, raw json.RawMessage, revision int64) (policy.Resource, error) {
	_, res, err := d.LoadLocal(ctx, caller, op, params, raw)
	if err != nil {
		return res, err
	}
	res.Revision = revision
	return res, nil
}
