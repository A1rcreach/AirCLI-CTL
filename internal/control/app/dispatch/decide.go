package dispatch

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
)

// Decision is the outcome of Decide: the authorization, the metadata and
// resource it was made on, any precomputed Hub follow-up verdicts, and
// the snapshot still() and list filtering reuse.
type Decision struct {
	Snap     authz.Snapshot
	Decision module.Decision
	Meta     api.OpMeta
	Resource module.Resource
	Hub      module.HubDecision
	Trace    []api.Text
	NodeID   string
}

// MetaOf returns the authorization metadata of op: the control-plane
// operation table for Control() ops, api.Spec.Meta for daemon ops.
func (d *Dispatcher) MetaOf(op api.Op) (api.OpMeta, error) {
	if def, ok := d.Ops[op]; ok {
		return def.Meta, nil
	}
	spec, ok := api.Ops[op]
	if !ok {
		return api.OpMeta{}, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.host.unknown_op", "op", fmt.Sprint(op)), fmt.Sprintf("unknown operation %s", op))
	}
	if spec.Meta.Mode == "" {
		return api.OpMeta{}, api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), fmt.Sprintf("operation %s has no authorization metadata in the contract", op))
	}
	if !api.ValidMode(spec.Meta.Mode) {
		return api.OpMeta{}, api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), fmt.Sprintf("operation %s has invalid authorization metadata %q in the contract", op, spec.Meta.Mode))
	}
	return spec.Meta, nil
}

func describedOf(op api.Op, res module.Resource) api.NodeDescribed {
	out := api.NodeDescribed{Kind: res.Type, Name: res.ID, Owner: res.Owner, Revision: res.Revision}
	sets := res.StateAttrs()
	switch {
	case (op == api.OpServiceCreate || op == api.OpServiceUpdate) && len(sets) == 2:
		out.Service, out.Proposed = sets[0], sets[1]
	case op == api.OpReconcilePlan || op == api.OpReconcileStatus || op == api.OpReconcileApply:
		if len(sets) > 0 {
			out.Services = sets
		}
	case len(sets) > 1:
		out.Services = sets
	case len(sets) == 1 && res.Type == module.Service:
		out.Service = sets[0]
	}
	return out
}

func resourceOfDescribed(out api.NodeDescribed) module.Resource {
	if out.Kind == module.Service && out.Name == "" {
		// Preserve empty states for unnamed scoped ops (0 reconciled/drifted services).
		res := module.KindResource(out.Kind)
		res.SetStates()
		res.Owner = out.Owner
		res.Revision = out.Revision
		res.BindServiceAttrs(out.Service, out.Proposed, out.Services)
		return res
	}
	res := module.NamedResource(out.Kind, out.Name)
	res.Owner = out.Owner
	res.Revision = out.Revision
	res.BindServiceAttrs(out.Service, out.Proposed, out.Services)
	if out.Kind != "" && out.Kind != module.None && len(res.StateAttrs()) == 0 {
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
func (d *Dispatcher) LoadLocal(ctx context.Context, caller module.Caller, op api.Op, params any, raw json.RawMessage) (api.OpMeta, module.Resource, error) {
	meta, err := d.MetaOf(op)
	if err != nil {
		return api.OpMeta{}, module.Resource{}, err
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
	// Authorization mode comes exclusively from the contract table.
	if res.Type != module.Service || res.ID == "" || d.Services == nil {
		return meta, res, nil
	}
	facts, err := d.Services.Resource(ctx, res.ID)
	if err != nil {
		return meta, res, err
	}
	res.Revision, res.States = facts.Revision, facts.States
	if res.ID != "" && len(res.StateAttrs()) == 0 {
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

func (d *Dispatcher) factsOfDescribed(op api.Op, out api.NodeDescribed) (api.OpMeta, module.Resource, error) {
	meta, err := d.MetaOf(op)
	if err != nil {
		return api.OpMeta{}, module.Resource{}, err
	}
	res := resourceOfDescribed(out)
	if res.ID != "" && res.Type == module.Service && len(res.StateAttrs()) == 0 {
		return meta, res, api.ErrorText(api.CodeDenied, api.Detail("err.detail.ctl.service_s_no_facts_to_authorize_against", "value", fmt.Sprint(res.ID)), fmt.Sprintf("service %s: no facts to authorize against", res.ID))
	}
	return meta, res, nil
}

// loadFacts loads the real resource of op without authorizing. Hub-global
// ops ignore the remote-execution meaning of nodeID. A NodeLocal remote
// target is described over StreamDescribe; otherwise facts load in this
// process.
func (d *Dispatcher) loadFacts(ctx context.Context, caller module.Caller, nodeID, opName string, params any, raw json.RawMessage) (api.OpMeta, module.Resource, string, error) {
	op := api.Op(opName)
	execNode := nodeID
	if !op.NodeLocal() {
		execNode = ""
	}
	if d.isRemoteNode(op, execNode) {
		out, err := d.describeRemote(ctx, execNode, op, raw)
		if err != nil {
			return api.OpMeta{}, module.Resource{}, execNode, err
		}
		meta, res, err := d.factsOfDescribed(op, out)
		return meta, res, execNode, err
	}
	if params == nil {
		spec, ok := api.Ops[op]
		if !ok {
			return api.OpMeta{}, module.Resource{}, execNode, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.host.unknown_op", "op", fmt.Sprint(op)), fmt.Sprintf("unknown operation %s", op))
		}
		params = spec.New()
		if len(raw) > 0 {
			if err := api.DecodeStrict(raw, params); err != nil {
				return api.OpMeta{}, module.Resource{}, execNode, err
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

func (d *Dispatcher) authorize(ctx context.Context, caller module.Caller, op api.Op, meta api.OpMeta, res module.Resource, nodeID string, withTrace bool) (authz.Snapshot, module.Decision, []api.Text) {
	snap := d.PDP.Snapshot(ctx, caller)
	req := d.decideReq(op, meta, res, nodeID)
	if withTrace {
		dec, trace := snap.Explain(req)
		return snap, dec, trace
	}
	return snap, snap.Decide(req), nil
}

func (d *Dispatcher) decideBareOnSnap(ctx context.Context, snap authz.Snapshot, caller module.Caller, nodeID string, op api.Op, withTrace bool) (Decision, error) {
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
	req := d.decideReq(op, meta, res, execNode)
	if withTrace {
		dec, trace := snap.Explain(req)
		return Decision{Snap: snap, Decision: dec, Meta: meta, Resource: res, Trace: trace, NodeID: execNode}, nil
	}
	return Decision{Snap: snap, Decision: snap.Decide(req), Meta: meta, Resource: res, NodeID: execNode}, nil
}

func (d *Dispatcher) verdictOf(op api.Op, dec module.Decision) api.Verdict {
	tier, write := d.rule(op)
	v := api.Verdict{Allow: dec.Allow, Effect: api.EffectRead, Confirm: tier.Tier()}
	switch {
	case write:
		v.Effect = api.EffectWrite
	case func() bool { def, ok := d.Ops[op]; return ok && def.Effect == module.SelfService }():
		v.Effect = api.EffectSelfService
	}
	if !dec.Allow {
		v.ReasonCode = dec.ReasonCode
	}
	return v
}

// Capabilities evaluates every registered op against a SINGLE PDP Snapshot
// transaction, guaranteeing a consistent authz_revision and zero N+1 DB reads.
func (d *Dispatcher) Capabilities(ctx context.Context, caller module.Caller, nodeID string) (api.CapabilitiesResult, error) {
	snap := d.PDP.Snapshot(ctx, caller)
	out := api.CapabilitiesResult{
		AuthzRevision:  snap.Revision(),
		AuthzExpiresAt: snap.NextTransitionAt(),
		Caller:         api.CapabilityCaller{Account: caller.User, Roles: snap.Roles()},
		WebReadOnly:    d.WebReadOnly,
		Ops:            make(map[string]api.Verdict, len(api.Ops)),
	}
	for op := range api.Ops {
		got, err := d.decideBareOnSnap(ctx, snap, caller, nodeID, op, false)
		if err != nil {
			return api.CapabilitiesResult{}, err
		}
		out.Ops[string(op)] = d.verdictOf(op, got.Decision)
	}
	return out, nil
}

// CheckBatch evaluates all items against a SINGLE PDP Snapshot transaction.
func (d *Dispatcher) CheckBatch(ctx context.Context, caller module.Caller, items []api.AccessCheckItem) (api.AccessCheckResult, error) {
	snap := d.PDP.Snapshot(ctx, caller)
	out := api.AccessCheckResult{
		AuthzRevision: snap.Revision(),
		Results:       make([]api.Verdict, 0, len(items)),
	}
	for i, it := range items {
		op := api.Op(it.Op)
		if _, ok := api.Ops[op]; !ok {
			return api.AccessCheckResult{}, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.ctl.item_d_s_v", "n", fmt.Sprint(i), "op", fmt.Sprint(it.Op), "other", "unknown operation"), fmt.Sprintf("item %d (%s): unknown operation", i, it.Op))
		}
		node := it.NodeID
		if !op.NodeLocal() {
			node = ""
		}
		var (
			got Decision
			err error
		)
		if it.Resource == "" && len(it.Params) == 0 {
			got, err = d.decideBareOnSnap(ctx, snap, caller, node, op, false)
		} else {
			params, body, perr := askedParams(op, it.Resource, it.Params)
			if perr != nil {
				return api.AccessCheckResult{}, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.ctl.item_d_s_v", "n", fmt.Sprint(i), "op", fmt.Sprint(it.Op), "other", fmt.Sprint(perr)), fmt.Sprintf("item %d (%s): %v", i, it.Op, perr))
			}
			meta, res, execNode, lerr := d.loadFacts(ctx, caller, node, string(op), params, body)
			if lerr != nil {
				err = lerr
			} else {
				dec := snap.Decide(d.decideReq(op, meta, res, execNode))
				var hub module.HubDecision
				if dec.Allow {
					hub, err = d.followUp(snap, op, params, res, execNode)
				}
				got = Decision{Snap: snap, Decision: dec, Meta: meta, Resource: res, Hub: hub, NodeID: execNode}
			}
		}
		if err != nil {
			if module.Code(err) == api.CodeInvalid {
				return api.AccessCheckResult{}, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.ctl.item_d_s_v", "n", fmt.Sprint(i), "op", fmt.Sprint(it.Op), "other", fmt.Sprint(err)), fmt.Sprintf("item %d (%s): %v", i, it.Op, err))
			}
			return api.AccessCheckResult{}, err
		}
		out.Results = append(out.Results, d.verdictOf(op, got.Decision))
	}
	return out, nil
}

// ExplainAsk evaluates one access.explain query with full structured trace.
func (d *Dispatcher) ExplainAsk(ctx context.Context, caller module.Caller, nodeID string, op api.Op, resource string, raw json.RawMessage) (api.AccessDecision, []api.Text, error) {
	if _, ok := api.Ops[op]; !ok {
		return api.AccessDecision{}, nil, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.host.unknown_operation", "operation", fmt.Sprint(op)), fmt.Sprintf("unknown operation %q", op))
	}
	node := nodeID
	if !op.NodeLocal() {
		node = ""
	}
	var (
		got Decision
		err error
	)
	if resource == "" && len(raw) == 0 {
		got, err = d.decideBareWith(ctx, caller, node, op, true)
	} else {
		params, body, perr := askedParams(op, resource, raw)
		if perr != nil {
			return api.AccessDecision{}, nil, perr
		}
		got, err = d.decideWith(ctx, caller, node, string(op), params, body, true)
	}
	if err != nil {
		return api.AccessDecision{}, nil, err
	}
	return api.AccessDecision{
		Allow:         got.Decision.Allow,
		Rule:          got.Decision.Rule,
		Detail:        got.Decision.Detail,
		ReasonCode:    got.Decision.ReasonCode,
		Roles:         got.Decision.Roles,
		AuthzRevision: got.Decision.Revision,
		Fields:        got.Decision.Fields,
	}, got.Trace, nil
}

func askedParams(op api.Op, resource string, raw json.RawMessage) (any, json.RawMessage, error) {
	spec, ok := api.Ops[op]
	if !ok {
		return nil, nil, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.host.unknown_operation", "operation", fmt.Sprint(op)), fmt.Sprintf("unknown operation %q", op))
	}
	if len(raw) > 0 {
		params := spec.New()
		if err := api.DecodeStrict(raw, params); err != nil {
			return nil, nil, err
		}
		return params, raw, nil
	}
	if resource == "" {
		return spec.New(), json.RawMessage("{}"), nil
	}
	if spec.Resource.Field == "" {
		return nil, nil, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.ctl.s_takes_no_resource", "value", fmt.Sprint(op)), fmt.Sprintf("%s takes no resource", op))
	}
	params, err := spec.Params(op, resource)
	if err != nil {
		return nil, nil, err
	}
	body, _ := json.Marshal(params)
	return params, body, nil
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
