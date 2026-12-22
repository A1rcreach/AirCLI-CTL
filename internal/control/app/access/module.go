// Package access serves the read-only authorization query operations
// (access.capabilities, access.check, access.explain). It delegates every
// decision to the sole PDP (control/app/authz) via narrow interfaces.
package access

import (
	"context"
	"encoding/json"
	"fmt"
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

// Targets is the Decide exit used by access queries.
type Targets interface {
	IsWebReadOnly() bool
	Rule(op api.Op) (api.Confirm, bool)
	LocalOp(op api.Op) (module.OpDef, bool)
	DecideAsk(ctx context.Context, caller module.Caller, nodeID, opName string, params any, raw json.RawMessage) (policy.Decision, policy.Resource, []policy.Step, error)
	DecideBareAsk(ctx context.Context, caller module.Caller, nodeID string, op api.Op) (policy.Decision, policy.Resource, []policy.Step, error)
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

func tokenAllows(caller module.Caller, op api.Op, nodeID, resource string) bool {
	if caller.TokenScopes == nil {
		return true
	}
	return caller.TokenScopes.Allows(string(op), nodeID, resource, resource == "")
}

func askedParams(op api.Op, resource string, raw json.RawMessage) (any, json.RawMessage, error) {
	spec, ok := api.Ops[op]
	if !ok {
		return nil, nil, fault.User(fault.Invalid, "err.detail.host.unknown_operation", map[string]string{"operation": fmt.Sprint(op)}, "unknown operation %q", op)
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
		return nil, nil, fault.User(fault.Invalid, "err.detail.ctl.s_takes_no_resource", map[string]string{"value": fmt.Sprint(op)}, "%s takes no resource", op)
	}
	params, err := spec.Params(op, resource)
	if err != nil {
		return nil, nil, err
	}
	body, _ := json.Marshal(params)
	return params, body, nil
}

func (m *Module) decideAsked(ctx context.Context, caller module.Caller, nodeID string, op api.Op, resource string, raw json.RawMessage) (policy.Decision, policy.Resource, []policy.Step, error) {
	if _, ok := api.Ops[op]; !ok {
		return policy.Decision{}, policy.Resource{}, nil, fault.User(fault.Invalid, "err.detail.host.unknown_operation", map[string]string{"operation": fmt.Sprint(op)}, "unknown operation %q", op)
	}
	if resource == "" && len(raw) == 0 {
		return m.Targets.DecideBareAsk(ctx, caller, nodeID, op)
	}
	params, body, err := askedParams(op, resource, raw)
	if err != nil {
		return policy.Decision{}, policy.Resource{}, nil, err
	}
	return m.Targets.DecideAsk(ctx, caller, nodeID, string(op), params, body)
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
	for op := range api.Ops {
		node := p.NodeID
		if !op.NodeLocal() {
			node = ""
		}
		dec, _, _, err := m.Targets.DecideBareAsk(ctx, c.Caller, node, op)
		if err != nil {
			return nil, err
		}
		if dec.Allow && !tokenAllows(c.Caller, op, node, "") {
			dec.Allow = false
			dec.ReasonCode = policy.ReasonDenied
		}
		out.Ops[string(op)] = m.verdict(op, dec)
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
		node := it.NodeID
		if !op.NodeLocal() {
			node = ""
		}
		dec, res, _, err := m.decideAsked(ctx, c.Caller, node, op, it.Resource, it.Params)
		if err != nil {
			if fault.KindOf(err) == fault.Invalid {
				return nil, fault.User(fault.Invalid, "err.detail.ctl.item_d_s_v", map[string]string{"n": fmt.Sprint(i), "op": fmt.Sprint(it.Op), "other": fmt.Sprint(err)}, "item %d (%s): %v", i, it.Op, err)
			}
			return nil, err
		}
		if dec.Allow && !tokenAllows(c.Caller, op, node, res.Name) {
			dec.Allow = false
			dec.ReasonCode = policy.ReasonDenied
		}
		out.Results = append(out.Results, m.verdict(op, dec))
	}
	return out, nil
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
	node := p.NodeID
	if !op.NodeLocal() {
		node = ""
	}
	dec, res, trace, err := m.decideAsked(ctx, subj, node, op, p.Resource, p.Params)
	if err != nil {
		return nil, err
	}
	if dec.Allow && !tokenAllows(subj, op, node, res.Name) {
		dec.Allow = false
		dec.ReasonCode = policy.ReasonDenied
	}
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
