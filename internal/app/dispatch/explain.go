package dispatch

import (
	"context"
	"encoding/json"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// explainModule serves policy.explain: the decision and rule trace policy
// would produce for an operation, computed by the operation's own resource
// loader so the explanation matches the real decision.
type explainModule struct{ d *Dispatcher }

// Explain is the dispatcher's own operation table: policy.explain.
func (d *Dispatcher) Explain() []module.OpDef {
	m := explainModule{d}
	return []module.OpDef{{Op: api.OpPolicyExplain, Class: access.PublicRead, Effect: module.Read, Resource: module.NoResource, Handler: m.explain}}
}

func (m explainModule) explain(c *module.Call) (any, error) {
	p := c.Params.(*api.PolicyExplainParams)
	op := api.Op(p.Op)
	def, ok := m.d.defs[op]
	if !ok {
		return nil, fault.New(fault.Invalid, "unknown operation %q", p.Op)
	}
	subj := c.Subject
	if p.Subject != "" && p.Subject != subj.User {
		if !c.Grant.Full() {
			return nil, fault.New(fault.Denied, "explaining another user's decisions requires admin")
		}
		s, err := m.d.Resolver.Lookup(c.Ctx, p.Subject)
		if err != nil {
			return nil, err
		}
		subj = s
	}
	params := api.Ops[op].New()
	if p.Resource != "" {
		// Name the resource in whichever field the operation uses.
		b, _ := json.Marshal(map[string]string{"name": p.Resource, "user": p.Resource, "owner": p.Resource,
			"group": p.Resource, "plan_id": p.Resource})
		_ = json.Unmarshal(b, params)
	}
	r := access.Request{Subject: subj, Op: p.Op, Class: def.Class, Write: def.Effect.Write()}
	res, err := def.Resource(context.WithoutCancel(c.Ctx), subj, params)
	if err != nil {
		return nil, err
	}
	r.Resource = res
	var dec access.Decision
	var trace []string
	if err := m.d.Policy.Read(c.Ctx, func(pr port.PolicyRepo) error {
		dec, trace = m.d.evaluator(pr).Explain(c.Ctx, r)
		return nil
	}); err != nil {
		return nil, err
	}
	return api.PolicyExplainResult{Subject: subj.Name(), Op: p.Op, Resource: p.Resource,
		Decision: api.PolicyDecision{Allow: dec.Allow, Rule: dec.Rule, Reason: dec.Reason, Scope: string(dec.Scope)},
		Trace:    trace}, nil
}
