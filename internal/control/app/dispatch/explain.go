package dispatch

import (
	"context"
	"encoding/json"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Explainer is an authorizer that also returns its rule trace.
type Explainer interface {
	Explain(ctx context.Context, c module.Caller, op api.Op, class policy.Class, res policy.Resource) (policy.Decision, []string, error)
}

// Lookup finds the caller of an account by name.
type Lookup func(ctx context.Context, name string) (module.Caller, error)

// ExplainModule serves policy.explain: the decision and rule trace policy
// gives for an operation, for the caller or (admin only) another account.
type ExplainModule struct {
	D       *Dispatcher
	Explain Explainer
	Lookup  Lookup
}

// Name is the module name.
func (m *ExplainModule) Name() string { return "explain" }

// Ops is the module's operation table.
func (m *ExplainModule) Ops() []module.OpDef {
	return []module.OpDef{{Op: api.OpPolicyExplain, Class: policy.Self, Effect: module.Read, Resource: module.NoResource, Handler: m.explain}}
}

func (m *ExplainModule) explain(c *module.Call) (any, error) {
	p := c.Params.(*api.PolicyExplainParams)
	op := api.Op(p.Op)
	spec, ok := api.Ops[op]
	if !ok {
		return nil, fault.New(fault.Invalid, "unknown operation %q", p.Op)
	}
	subj := c.Caller
	if p.Subject != "" && p.Subject != subj.User {
		if !c.Caller.Subject().Admin() {
			return nil, fault.New(fault.Denied, "explaining another user's decisions requires admin")
		}
		s, err := m.Lookup(c.Ctx, p.Subject)
		if err != nil {
			return nil, err
		}
		s.Via = c.Caller.Via
		subj = s
	}
	params := spec.New()
	if p.Resource != "" {
		b, _ := json.Marshal(map[string]string{"name": p.Resource, "user": p.Resource, "owner": p.Resource,
			"group": p.Resource, "plan_id": p.Resource})
		_ = json.Unmarshal(b, params)
	}
	ctx := context.WithoutCancel(c.Ctx)
	var class policy.Class
	var res policy.Resource
	var err error
	if def, local := m.D.Ops[op]; local {
		class = def.Class
		res, err = def.Resource(ctx, subj, params)
	} else if m.D.Daemon != nil {
		raw, _ := json.Marshal(params)
		class, res, err = m.D.describe(ctx, subj, op, raw)
	} else {
		err = fault.New(fault.Invalid, "unknown operation %q", p.Op)
	}
	if err != nil {
		return nil, err
	}
	dec, trace, err := m.Explain.Explain(ctx, subj, op, class, res)
	if err != nil {
		return nil, err
	}
	return api.PolicyExplainResult{Subject: subj.User, Op: p.Op, Resource: p.Resource,
		Decision: api.PolicyDecision{Allow: dec.Allow, Rule: dec.Rule, Reason: dec.Reason, ReasonCode: dec.ReasonCode, Scope: string(dec.Scope),
			Roles: dec.Roles, AuthzRevision: dec.Revision},
		Trace: trace}, nil
}
