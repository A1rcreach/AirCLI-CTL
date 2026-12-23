package dispatch

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/air-kit/go/authz/schema"
)

// Decision is the outcome of Decide: the authorization, the class and
// resource it was made on, any precomputed Hub follow-up verdicts, and
// the snapshot still() and list filtering reuse.
type Decision struct {
	Snap     authz.Snapshot
	Decision module.Decision
	Meta     schema.ActionMeta
	Resource module.Resource
	Hub      module.HubDecision
	Trace    []api.Text
	NodeID   string
}

// MetaOf returns the authorization metadata of op: the control-plane
// operation table for Control() ops, api.Spec.Meta for daemon ops.
func (d *Dispatcher) MetaOf(op api.Op) (schema.ActionMeta, error) {
	if def, ok := d.Ops[op]; ok {
		return def.Meta, nil
	}
	spec, ok := api.Ops[op]
	if !ok {
		return schema.ActionMeta{}, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.host.unknown_op", "op", fmt.Sprint(op)), fmt.Sprintf("unknown operation %s", op))
	}
	if spec.Meta.Mode == "" {
		return schema.ActionMeta{}, api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), fmt.Sprintf("operation %s has no authorization metadata in the contract", op))
	}
	meta, ok := module.OpMetaOf(op, spec.Meta)
	if !ok {
		return schema.ActionMeta{}, api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), fmt.Sprintf("operation %s has invalid authorization metadata %q in the contract", op, spec.Meta.Mode))
	}
	return meta, nil
}

func describedOf(op api.Op, res module.Resource) api.NodeDescribed {
	out := api.NodeDescribed{Kind: res.Type, Name: res.ID, Owner: res.Owner, Revision: res.Revision}
	switch {
	case (op == api.OpServiceCreate || op == api.OpServiceUpdate) && len(res.AttrSets) == 2:
		out.Service, out.Proposed = res.AttrSets[0], res.AttrSets[1]
	case op == api.OpReconcilePlan || op == api.OpReconcileStatus || op == api.OpReconcileApply:
		if len(res.AttrSets) > 0 {
			out.Services = res.AttrSets
		}
	case len(res.AttrSets) > 1:
		out.Services = res.AttrSets
	case len(res.AttrSets) == 1 && res.Type == module.Service:
		out.Service = res.AttrSets[0]
	}
	return out
}

func resourceOfDescribed(out api.NodeDescribed) module.Resource {
	if out.Kind == module.Service && out.Name == "" {
		// Preserve empty AttrSets for unnamed scoped ops (0 reconciled/drifted services).
		res := module.KindResource(out.Kind)
		res.AttrSets = nil
		res.Owner = out.Owner
		res.Revision = out.Revision
		res.BindServiceAttrs(out.Service, out.Proposed, out.Services)
		return res
	}
	res := module.NamedResource(out.Kind, out.Name)
	res.Owner = out.Owner
	res.Revision = out.Revision
	res.BindServiceAttrs(out.Service, out.Proposed, out.Services)
	if out.Kind != "" && out.Kind != module.None && len(res.AttrSets) == 0 {
		res = module.KindResource(out.Kind)
		res.ID, res.Owner, res.Revision = out.Name, out.Owner, out.Revision
		if out.Name != "" {
			res = module.NamedResource(out.Kind, out.Name)
			res.Owner, res.Revision = out.Owner, out.Revision
		}
	}
	return res
}

// LoadLocal loads the facts of op in this process: control-plane ops
// through def.Resource, daemon ops through the local Daemon.Describe,
// then service facts from this node's records.
func (d *Dispatcher) LoadLocal(ctx context.Context, caller module.Caller, op api.Op, params any, raw json.RawMessage) (schema.ActionMeta, module.Resource, error) {
	meta, err := d.MetaOf(op)
	if err != nil {
		return schema.ActionMeta{}, module.Resource{}, err
	}
	if def, ok := d.Ops[op]; ok {
		res, err := def.Resource(ctx, caller, params)
		return meta, res, err
	}
	if d.Daemon == nil {
		return meta, module.Resource{}, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.host.unknown_op", "op", fmt.Sprint(op)), fmt.Sprintf("unknown operation %s", op))
	}
	res, err := d.Daemon.Describe(ctx, caller, op, raw)
	if err != nil {
		return meta, res, err
	}
	// Authorization class comes exclusively from the contract table.
	if res.Type != module.Service || res.ID == "" || d.Services == nil {
		return meta, res, nil
	}
	facts, err := d.Services.Resource(ctx, res.ID)
	if err != nil {
		return meta, res, err
	}
	res.Revision, res.AttrSets = facts.Revision, facts.AttrSets
	if res.ID != "" && len(res.AttrSets) == 0 {
		return meta, res, api.ErrorText(api.CodeDenied, api.Detail("err.detail.ctl.service_s_no_facts_to_authorize_against", "value", fmt.Sprint(res.ID)), fmt.Sprintf("service %s: no facts to authorize against", res.ID))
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

func (d *Dispatcher) factsOfDescribed(op api.Op, out api.NodeDescribed) (schema.ActionMeta, module.Resource, error) {
	meta, err := d.MetaOf(op)
	if err != nil {
		return schema.ActionMeta{}, module.Resource{}, err
	}
	res := resourceOfDescribed(out)
	if res.ID != "" && res.Type == module.Service && len(res.AttrSets) == 0 {
		return meta, res, api.ErrorText(api.CodeDenied, api.Detail("err.detail.ctl.service_s_no_facts_to_authorize_against", "value", fmt.Sprint(res.ID)), fmt.Sprintf("service %s: no facts to authorize against", res.ID))
	}
	return meta, res, nil
}

// loadFacts loads the real resource of op without authorizing. Hub-global
// ops ignore the remote-execution meaning of nodeID. A NodeLocal remote
// target is described over StreamDescribe; otherwise facts load in this
// process.
func (d *Dispatcher) loadFacts(ctx context.Context, caller module.Caller, nodeID, opName string, params any, raw json.RawMessage) (schema.ActionMeta, module.Resource, string, error) {
	op := api.Op(opName)
	execNode := nodeID
	if !op.NodeLocal() {
		execNode = ""
	}
	if d.isRemoteNode(op, execNode) {
		out, err := d.describeRemote(ctx, execNode, op, raw)
		if err != nil {
			return schema.ActionMeta{}, module.Resource{}, execNode, err
		}
		meta, res, err := d.factsOfDescribed(op, out)
		return meta, res, execNode, err
	}
	if params == nil {
		spec, ok := api.Ops[op]
		if !ok {
			return schema.ActionMeta{}, module.Resource{}, execNode, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.host.unknown_op", "op", fmt.Sprint(op)), fmt.Sprintf("unknown operation %s", op))
		}
		params = spec.New()
		if len(raw) > 0 {
			if err := api.DecodeStrict(raw, params); err != nil {
				return schema.ActionMeta{}, module.Resource{}, execNode, err
			}
		}
	}
	meta, res, err := d.LoadLocal(ctx, caller, op, params, raw)
	return meta, res, execNode, err
}

// Decide is the single authorization exit: it loads the target facts once
// (in-process or over one StreamDescribe), evaluates the outer decision on the
// zero-trace hot path (snap.Decide), and when allowed runs follow-up
// authorization (show/apply/adopt) on the same PDP snapshot and loaded facts
// with no second describe.
func (d *Dispatcher) Decide(ctx context.Context, caller module.Caller, nodeID, opName string, params any, raw json.RawMessage) (Decision, error) {
	return d.decideWith(ctx, caller, nodeID, opName, params, raw, false)
}

// Explain is Decide with full structured audit trace enabled (snap.Explain),
// used exclusively by access.explain diagnostic queries.
func (d *Dispatcher) Explain(ctx context.Context, caller module.Caller, nodeID, opName string, params any, raw json.RawMessage) (Decision, error) {
	return d.decideWith(ctx, caller, nodeID, opName, params, raw, true)
}

func (d *Dispatcher) decideWith(ctx context.Context, caller module.Caller, nodeID, opName string, params any, raw json.RawMessage, withTrace bool) (Decision, error) {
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
	snap, dec, trace := d.authorize(ctx, caller, op, meta, res, execNode, withTrace)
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
// access.check) on the zero-trace hot path. OwnerRelation control-plane ops
// resolve their zero-params resource so self-defaulted own-resource ops (such
// as access.explain, identity.session.list, identity.token.list) agree with
// Dispatch.
func (d *Dispatcher) DecideBare(ctx context.Context, caller module.Caller, nodeID string, op api.Op) (Decision, error) {
	return d.decideBareWith(ctx, caller, nodeID, op, false)
}

// ExplainBare is DecideBare with full structured audit trace enabled.
func (d *Dispatcher) ExplainBare(ctx context.Context, caller module.Caller, nodeID string, op api.Op) (Decision, error) {
	return d.decideBareWith(ctx, caller, nodeID, op, true)
}

func (d *Dispatcher) decideBareWith(ctx context.Context, caller module.Caller, nodeID string, op api.Op, withTrace bool) (Decision, error) {
	execNode := nodeID
	if !op.NodeLocal() {
		execNode = ""
	}
	meta, err := d.MetaOf(op)
	if err != nil {
		return Decision{}, err
	}
	spec := api.Ops[op]
	res := module.KindResource(string(spec.Resource.Of()))
	if def, ok := d.Ops[op]; ok && meta.AllowsRelation("owner") && !d.isRemoteNode(op, execNode) {
		res, err = def.Resource(ctx, caller, spec.New())
		if err != nil {
			return Decision{}, err
		}
	}
	snap, dec, trace := d.authorize(ctx, caller, op, meta, res, execNode, withTrace)
	return Decision{Snap: snap, Decision: dec, Meta: meta, Resource: res, Trace: trace, NodeID: execNode}, nil
}

func (d *Dispatcher) authorize(ctx context.Context, caller module.Caller, op api.Op, meta schema.ActionMeta, res module.Resource, nodeID string, withTrace bool) (authz.Snapshot, module.Decision, []api.Text) {
	snap := d.PDP.Snapshot(ctx, caller)
	req := d.decideReq(op, meta, res, nodeID)
	if withTrace {
		dec, trace := snap.Explain(req)
		return snap, dec, trace
	}
	return snap, snap.Decide(req), nil
}

// DecideAsk is Decide/Explain for access queries: decision, resource and optional trace.
func (d *Dispatcher) DecideAsk(ctx context.Context, caller module.Caller, nodeID, opName string, params any, raw json.RawMessage, explain bool) (module.Decision, module.Resource, []api.Text, error) {
	got, err := d.decideWith(ctx, caller, nodeID, opName, params, raw, explain)
	return got.Decision, got.Resource, got.Trace, err
}

// DecideBareAsk is DecideBare/ExplainBare for access.capabilities and bare access.check / access.explain.
func (d *Dispatcher) DecideBareAsk(ctx context.Context, caller module.Caller, nodeID string, op api.Op, explain bool) (module.Decision, module.Resource, []api.Text, error) {
	got, err := d.decideBareWith(ctx, caller, nodeID, op, explain)
	return got.Decision, got.Resource, got.Trace, err
}

// Reload stamps the describe-time revision onto a freshly loaded local resource.
func (d *Dispatcher) Reload(ctx context.Context, caller module.Caller, op api.Op, params any, raw json.RawMessage, revision int64) (module.Resource, error) {
	_, res, err := d.LoadLocal(ctx, caller, op, params, raw)
	if err != nil {
		return res, err
	}
	res.Revision = revision
	return res, nil
}
