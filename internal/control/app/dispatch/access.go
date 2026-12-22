package dispatch

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Snapshot is the authorization data of one caller as one read
// transaction saw it (control/app/authz.Snapshot).
type Snapshot interface {
	Decide(op api.Op, class policy.Class, res policy.Resource) (policy.Decision, []policy.Step)
	Revision() int64
	Roles() []string
}

// Snapshots reads a caller's authorization data.
type Snapshots func(ctx context.Context, c module.Caller) Snapshot

// Lookup finds the caller of an account by name.
type Lookup func(ctx context.Context, name string) (module.Caller, error)

// AccessModule serves the facts of what a caller may do:
// access.capabilities (every operation on no particular resource),
// access.check (a batch of operations on resources) and access.explain
// (one decision with its rule trace, for the caller or, admin only,
// another account). Each decides with the dispatcher's own rule, targets
// and policy: there is no second path to a decision.
type AccessModule struct {
	D         *Dispatcher
	Snapshots Snapshots
	Lookup    Lookup
}

// Name is the module name.
func (m *AccessModule) Name() string { return "access" }

// Ops is the module's operation table.
func (m *AccessModule) Ops() []module.OpDef {
	none := module.NoResource
	return []module.OpDef{
		{Op: api.OpAccessCapabilities, Class: policy.Self, Effect: module.Read, Resource: none, Handler: m.capabilities},
		{Op: api.OpAccessCheck, Class: policy.Self, Effect: module.Read, Resource: none, Handler: m.check},
		{Op: api.OpAccessExplain, Class: policy.Self, Effect: module.Read, Resource: none, Handler: m.explain},
	}
}

// verdict is the client's form of a decision on op.
func (m *AccessModule) verdict(op api.Op, d policy.Decision) api.Verdict {
	tier, write := m.D.rule(op)
	v := api.Verdict{Allow: d.Allow, Effect: api.EffectRead, Confirm: tier.Tier()}
	switch {
	case write:
		v.Effect = api.EffectWrite
	case m.D.Ops[op].Effect == module.SelfService:
		v.Effect = api.EffectSelfService
	}
	if !d.Allow {
		v.ReasonCode = d.ReasonCode
	}
	return v
}

// classes is the class of each daemon operation, as the host agent reports
// it (none without a daemon).
func (m *AccessModule) classes(ctx context.Context) (map[string]policy.Class, error) {
	if m.D.Daemon == nil {
		return nil, nil
	}
	return m.D.Daemon.Classes(ctx)
}

// bare is the class and target of op on no particular resource: a control
// service operation's from its loader for zero params, a daemon
// operation's the bare kind the operation table declares, with the class
// the host agent reports (the two operations its dispatcher answers itself
// only the control service may send: internal; the host agent keeps the table
// once asked).
func (m *AccessModule) bare(ctx context.Context, caller module.Caller, op api.Op) (policy.Class, policy.Resource, error) {
	spec := api.Ops[op]
	if def, local := m.D.Ops[op]; local {
		res, err := def.Resource(ctx, caller, spec.New())
		return def.Class, res, err
	}
	classes, err := m.classes(ctx)
	if err != nil {
		return 0, policy.Resource{}, err
	}
	class, ok := classes[string(op)]
	if !ok {
		class = policy.Internal
	}
	return class, policy.Resource{Kind: string(spec.Resource.Of())}, nil
}

// capabilities decides every operation of the table for the caller on
// no particular resource.
func (m *AccessModule) capabilities(c *module.Call) (any, error) {
	ctx := context.WithoutCancel(c.Ctx)
	snap := m.Snapshots(ctx, c.Caller)
	out := api.CapabilitiesResult{AuthzRevision: snap.Revision(), Caller: api.CapabilityCaller{Account: c.Caller.User, Roles: snap.Roles()},
		WebReadOnly: m.D.WebReadOnly, Ops: map[string]api.Verdict{}}
	for op := range api.Ops {
		class, res, err := m.bare(ctx, c.Caller, op)
		if err != nil {
			return nil, err
		}
		d, _ := snap.Decide(op, class, res)
		out.Ops[string(op)] = m.verdict(op, d)
	}
	return out, nil
}

// check decides each item for the caller, all on one snapshot: an item
// naming no resource as capabilities does, one naming a resource as the
// dispatcher does for a request naming it.
func (m *AccessModule) check(c *module.Call) (any, error) {
	p := c.Params.(*api.AccessCheckParams)
	if len(p.Items) > api.AccessCheckMax {
		return nil, fault.User(fault.Invalid, "err.detail.host.at_most_items_got", map[string]string{"most": fmt.Sprint(api.AccessCheckMax), "got": fmt.Sprint(len(p.Items))}, "at most %d items, got %d", api.AccessCheckMax, len(p.Items))
	}
	ctx := context.WithoutCancel(c.Ctx)
	snap := m.Snapshots(ctx, c.Caller)
	out := api.AccessCheckResult{AuthzRevision: snap.Revision(), Results: make([]api.Verdict, 0, len(p.Items))}
	for i, it := range p.Items {
		op := api.Op(it.Op)
		class, res, err := m.decideTarget(ctx, c.Caller, op, it.Resource)
		if err != nil {
			e := module.APIError(err)
			return nil, api.ErrorText(e.Code, api.Detail("err.detail.host.check_item", "item", strconv.Itoa(i), "op", it.Op), e.Error())
		}
		d, _ := snap.Decide(op, class, res)
		out.Results = append(out.Results, m.verdict(op, d))
	}
	return out, nil
}

// decideTarget is the class of op and the facts of the resource named.
func (m *AccessModule) decideTarget(ctx context.Context, caller module.Caller, op api.Op, resource string) (policy.Class, policy.Resource, error) {
	spec, ok := api.Ops[op]
	if !ok {
		return 0, policy.Resource{}, fault.User(fault.Invalid, "err.detail.host.unknown_operation", map[string]string{"operation": fmt.Sprint(op)}, "unknown operation %q", op)
	}
	if resource == "" {
		return m.bare(ctx, caller, op)
	}
	params, err := spec.Params(op, resource)
	if err != nil {
		return 0, policy.Resource{}, err
	}
	raw, _ := json.Marshal(params)
	return m.D.target(ctx, caller, "", op, params, raw)
}

func (m *AccessModule) explain(c *module.Call) (any, error) {
	p := c.Params.(*api.AccessExplainParams)
	subj := c.Caller
	if p.Account != "" && p.Account != subj.User {
		if !c.Caller.Subject().Admin() {
			return nil, fault.User(fault.Denied, "err.detail.host.explaining_another_user_s_decisions_requ", nil, "explaining another user's decisions requires admin")
		}
		s, err := m.Lookup(c.Ctx, p.Account)
		if err != nil {
			return nil, err
		}
		s.Via = c.Caller.Via
		subj = s
	}
	ctx := context.WithoutCancel(c.Ctx)
	class, res, err := m.decideTarget(ctx, subj, api.Op(p.Op), p.Resource)
	if err != nil {
		return nil, err
	}
	dec, trace := m.Snapshots(ctx, subj).Decide(api.Op(p.Op), class, res)
	return api.AccessExplainResult{Account: subj.User, Op: p.Op, Resource: p.Resource,
		Decision: api.AccessDecision{Allow: dec.Allow, Rule: dec.Rule, Detail: dec.Detail, ReasonCode: dec.ReasonCode, Scope: string(dec.Scope),
			Roles: dec.Roles, AuthzRevision: dec.Revision},
		Trace: steps(trace)}, nil
}

// steps is a decision's trace as texts for the reader.
func steps(trace []policy.Step) []api.Text {
	out := make([]api.Text, 0, len(trace))
	for _, st := range trace {
		out = append(out, api.Text{Key: st.Key, Args: st.Args})
	}
	return out
}
