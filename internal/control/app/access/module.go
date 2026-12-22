// Package access serves the read-only authorization query operations
// (access.capabilities, access.check, access.explain). It delegates every
// decision to the sole PDP (control/app/authz) via narrow interfaces.
package access

import (
	"fmt"
	"context"
	"encoding/json"
	"strconv"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// PDP is the single Policy Decision Point.
type PDP interface {
	Snapshot(ctx context.Context, c module.Caller) authz.Snapshot
}

// Targets resolves operation metadata, resource facts, and UI rule metadata.
type Targets interface {
	IsWebReadOnly() bool
	Rule(op api.Op) (api.Confirm, bool)
	LocalOp(op api.Op) (module.OpDef, bool)
	RemoteNode(nodeID string) bool
	IsRemoteOp(op api.Op, nodeID string) bool
	Target(ctx context.Context, caller module.Caller, nodeID string, op api.Op, params any, raw json.RawMessage) (policy.OpMeta, policy.Resource, error)
	Bare(ctx context.Context, caller module.Caller, nodeID string, op api.Op) (policy.OpMeta, policy.Resource, error)
	ItemResource(ctx context.Context, caller module.Caller, nodeID string, def module.OpDef, itemOp api.Op, name string) (policy.Resource, error)
	RemoteDescribeMany(ctx context.Context, caller module.Caller, nodeID string, asks []api.NodeDescribeAsk) (map[api.Op]api.NodeDescribeResult, error)
	RemoteMetas(ctx context.Context, caller module.Caller, nodeID string) (map[string]policy.OpMeta, error)
	FactsOf(nodeID string, op api.Op, out api.NodeDescribeResult) (policy.OpMeta, policy.Resource, error)
}

// Lookup resolves an account name into a Caller (for admin access.explain).
type Lookup func(ctx context.Context, name string) (module.Caller, error)

// Module serves access.capabilities, access.check, and access.explain.
type Module struct {
	PDP     PDP
	Targets Targets
	Lookup  Lookup
}

// Name returns the module name.
func (m *Module) Name() string { return "access" }

// Ops returns the module's operation definitions.
func (m *Module) Ops() []module.OpDef {
	return []module.OpDef{
		{Op: api.OpAccessCapabilities, Meta: policy.OpMeta{Mode: policy.ModeSelf}, Effect: module.Read, Resource: module.NoResource, Handler: m.capabilities},
		{Op: api.OpAccessCheck, Meta: policy.OpMeta{Mode: policy.ModeSelf}, Effect: module.Read, Resource: module.NoResource, Handler: m.check},
		{Op: api.OpAccessExplain, Meta: policy.OpMeta{Mode: policy.ModeAuthorized, OwnerRelation: true}, Effect: module.Read, Resource: m.explainResource, Handler: m.explain},
	}
}

func (m *Module) judge(snap authz.Snapshot, op api.Op, meta policy.OpMeta, res policy.Resource, resource, nodeID string) (policy.Decision, []policy.Step) {
	req := authz.DecideRequest{
		Op:         op,
		Meta:       meta,
		Resource:   res,
		NodeID:     nodeID,
		NodeLocal:  op.NodeLocal(),
		Collection: false,
	}
	if def, ok := m.Targets.LocalOp(op); ok && def.Items.OpensCollection() {
		if resource == "" {
			req.Collection = true
			if def.Items.Op != "" && def.Items.Op != op {
				req.ItemOp = def.Items.Op
				if itemDef, local := m.Targets.LocalOp(def.Items.Op); local {
					req.ItemMeta = itemDef.Meta
				} else {
					req.ItemMeta = meta
				}
			}
		} else if def.Items.Op != "" {
			req.Op = def.Items.Op
			if itemDef, local := m.Targets.LocalOp(def.Items.Op); local {
				req.Meta = itemDef.Meta
			}
		}
	}
	req.NodeLocal = req.Op.NodeLocal()
	return snap.Decide(req)
}

func (m *Module) verdict(op api.Op, d policy.Decision) api.Verdict {
	tier, write := m.Targets.Rule(op)
	v := api.Verdict{Allow: d.Allow, Effect: api.EffectRead, Confirm: tier.Tier()}
	switch {
	case write:
		v.Effect = api.EffectWrite
	case func() bool { def, ok := m.Targets.LocalOp(op); return ok && def.Effect == module.SelfService }():
		v.Effect = api.EffectSelfService
	}
	if !d.Allow {
		v.ReasonCode = d.ReasonCode
	}
	return v
}

func (m *Module) capabilities(c *module.Call) (any, error) {
	p := c.Params.(*api.CapabilitiesParams)
	ctx := context.WithoutCancel(c.Ctx)
	snap := m.PDP.Snapshot(ctx, c.Caller)
	out := api.CapabilitiesResult{
		AuthzRevision:  snap.Revision(),
		AuthzExpiresAt: snap.NextTransitionAt(),
		Caller:         api.CapabilityCaller{Account: c.Caller.User, Roles: snap.Roles()},
		WebReadOnly:    m.Targets.IsWebReadOnly(),
		Ops:            map[string]api.Verdict{},
	}
	var described map[api.Op]api.NodeDescribeResult
	var remoteMetas map[string]policy.OpMeta
	if m.Targets.RemoteNode(p.Node) {
		var asks []api.NodeDescribeAsk
		for op := range api.Ops {
			if _, local := m.Targets.LocalOp(op); local && op.NodeLocal() {
				asks = append(asks, api.NodeDescribeAsk{Op: op, Params: json.RawMessage("{}")})
			}
		}
		var err error
		described, err = m.Targets.RemoteDescribeMany(ctx, c.Caller, p.Node, asks)
		if err != nil {
			return nil, err
		}
		remoteMetas, err = m.Targets.RemoteMetas(ctx, c.Caller, p.Node)
		if err != nil {
			return nil, err
		}
	}
	for op := range api.Ops {
		node := p.Node
		if !op.NodeLocal() {
			node = ""
		}
		var meta policy.OpMeta
		var res policy.Resource
		var err error
		if described != nil && op.NodeLocal() {
			if item, ok := described[op]; ok {
				meta, res, err = m.Targets.FactsOf(node, op, item)
			} else {
				spec := api.Ops[op]
				var ok bool
				meta, ok = remoteMetas[string(op)]
				if !ok {
					meta = policy.OpMeta{Mode: policy.ModeInternal}
				}
				res = policy.KindResource(string(spec.Resource.Of()))
			}
		} else {
			meta, res, err = m.Targets.Bare(ctx, c.Caller, node, op)
		}
		if err != nil {
			return nil, err
		}
		d, _ := m.judge(snap, op, meta, res, "", node)
		out.Ops[string(op)] = m.verdict(op, d)
	}
	return out, nil
}

func (m *Module) check(c *module.Call) (any, error) {
	p := c.Params.(*api.AccessCheckParams)
	if len(p.Items) > api.AccessCheckMax {
		return nil, fault.User(fault.Invalid, "err.detail.host.at_most_items_got", map[string]string{"most": fmt.Sprint(api.AccessCheckMax), "got": fmt.Sprint(len(p.Items))}, "at most %d items, got %d", api.AccessCheckMax, len(p.Items))
	}
	ctx := context.WithoutCancel(c.Ctx)
	snap := m.PDP.Snapshot(ctx, c.Caller)
	out := api.AccessCheckResult{AuthzRevision: snap.Revision(), Results: make([]api.Verdict, 0, len(p.Items))}
	for i, it := range p.Items {
		op := api.Op(it.Op)
		node := it.Node
		if !op.NodeLocal() {
			node = ""
		}
		meta, res, err := m.decideTarget(ctx, c.Caller, node, op, it.Resource)
		if err != nil {
			return nil, fault.User(fault.Invalid, "err.detail.ctl.item_d_s_v", map[string]string{"n": fmt.Sprint(i), "value": fmt.Sprint(it.Op), "value2": fmt.Sprint(err)}, "item %d (%s): %v", i, it.Op, err)
		}
		d, _ := m.judge(snap, op, meta, res, it.Resource, node)
		out.Results = append(out.Results, m.verdict(op, d))
	}
	return out, nil
}

func (m *Module) decideTarget(ctx context.Context, caller module.Caller, nodeID string, op api.Op, resource string) (policy.OpMeta, policy.Resource, error) {
	spec, ok := api.Ops[op]
	if !ok {
		return policy.OpMeta{}, policy.Resource{}, fault.User(fault.Invalid, "err.detail.host.unknown_operation", map[string]string{"operation": fmt.Sprint(op)}, "unknown operation %q", op)
	}
	if resource == "" {
		return m.Targets.Bare(ctx, caller, nodeID, op)
	}
	if spec.Resource.Field == "" {
		return policy.OpMeta{}, policy.Resource{}, fault.User(fault.Invalid, "err.detail.ctl.s_takes_no_resource", map[string]string{"value": fmt.Sprint(op)}, "%s takes no resource", op)
	}
	if def, local := m.Targets.LocalOp(op); local && def.Items.OpensCollection() {
		itemOp := def.Items.Op
		if itemOp == "" {
			itemOp = op
		}
		res, err := m.Targets.ItemResource(ctx, caller, nodeID, def, itemOp, resource)
		if err != nil {
			return policy.OpMeta{}, policy.Resource{}, err
		}
		meta := def.Meta
		if itemDef, ok := m.Targets.LocalOp(itemOp); ok {
			meta = itemDef.Meta
		}
		return meta, res, nil
	}
	if spec.Resource.Field == "" && spec.Resource.Of() != api.ResourceNone && spec.Resource.Of() != api.ResourceSystem {
		if def, local := m.Targets.LocalOp(op); local && !m.Targets.IsRemoteOp(op, nodeID) {
			return def.Meta, policy.NamedResource(string(spec.Resource.Of()), resource), nil
		}
	}
	params, err := spec.Params(op, resource)
	if err != nil {
		return policy.OpMeta{}, policy.Resource{}, err
	}
	raw, _ := json.Marshal(params)
	return m.Targets.Target(ctx, caller, nodeID, op, params, raw)
}

func (m *Module) explainResource(_ context.Context, caller module.Caller, params any) (policy.Resource, error) {
	p := params.(*api.AccessExplainParams)
	name := p.Account
	if name == "" {
		name = caller.User
	}
	return policy.OwnedResource(policy.Account, name, name), nil
}

func (m *Module) explain(c *module.Call) (any, error) {
	p := c.Params.(*api.AccessExplainParams)
	subj := c.Caller
	if p.Account != "" && p.Account != subj.User {
		s, err := m.Lookup(c.Ctx, p.Account)
		if err != nil {
			return nil, err
		}
		s.Via = c.Caller.Via
		subj = s
	}
	ctx := context.WithoutCancel(c.Ctx)
	op := api.Op(p.Op)
	node := p.Node
	if !op.NodeLocal() {
		node = ""
	}
	meta, res, err := m.decideTarget(ctx, subj, node, op, p.Resource)
	if err != nil {
		return nil, err
	}
	snap := m.PDP.Snapshot(ctx, subj)
	dec, trace := m.judge(snap, op, meta, res, p.Resource, node)
	return api.AccessExplainResult{
		Account:  subj.User,
		Op:       p.Op,
		Resource: p.Resource,
		Decision: api.AccessDecision{
			Allow:         dec.Allow,
			Rule:          dec.Rule,
			Detail:        dec.Detail,
			ReasonCode:    dec.ReasonCode,
			Roles:         dec.Roles,
			AuthzRevision: dec.Revision,
			Fields:        dec.Fields.Slice(),
		},
		Trace: steps(trace),
	}, nil
}

func steps(trace []policy.Step) []api.Text {
	out := make([]api.Text, 0, len(trace))
	for _, st := range trace {
		out = append(out, api.Text{Key: st.Key, Args: st.Args})
	}
	return out
}

var _ = strconv.Itoa
