// Package access serves the read-only authorization query operations
// (access.capabilities, access.check, access.explain). It delegates every
// decision to the control plane's single PEP/PDP exit without duplicating
// token-scope filtering or touching any policy engine package.
package access

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Evaluator is the single-snapshot query surface provided by control/app/dispatch.
type Evaluator interface {
	Capabilities(ctx context.Context, caller module.Caller, nodeID string) (api.CapabilitiesResult, error)
	CheckBatch(ctx context.Context, caller module.Caller, items []api.AccessCheckItem) (api.AccessCheckResult, error)
	ExplainAsk(ctx context.Context, caller module.Caller, nodeID string, op api.Op, resource string, raw json.RawMessage) (api.AccessDecision, []api.Text, error)
}

// Lookup resolves an account name into a Caller (for admin access.explain).
type Lookup func(ctx context.Context, name string) (module.Caller, error)

// Module serves access.capabilities, access.check, and access.explain.
type Module struct {
	Eval   Evaluator
	Lookup Lookup
}

// Name returns the module name.
func (m *Module) Name() string { return "access" }

// Ops returns the module's operation definitions.
func (m *Module) Ops() []module.OpDef {
	return []module.OpDef{
		module.Typed(module.OpDef{Op: api.OpAccessCapabilities, Meta: api.OpMeta{Mode: api.ModeSelf}, Effect: module.Read, Resource: module.NoResource}, m.capabilities),
		module.Typed(module.OpDef{Op: api.OpAccessCheck, Meta: api.OpMeta{Mode: api.ModeSelf}, Effect: module.Read, Resource: module.NoResource}, m.check),
		module.Typed(module.OpDef{Op: api.OpAccessExplain, Meta: api.OpMeta{Mode: api.ModeAuthorized, OwnerRelation: true}, Effect: module.Read, Resource: module.TypedResourceLoader(m.explainResource)}, m.explain),
	}
}

func (m *Module) capabilities(c module.TypedCall[api.CapabilitiesParams]) (api.CapabilitiesResult, error) {
	return m.Eval.Capabilities(context.WithoutCancel(c.Ctx), c.Caller, c.Params.NodeID)
}

func (m *Module) check(c module.TypedCall[api.AccessCheckParams]) (any, error) {
	p := c.Params
	if len(p.Items) > api.AccessCheckMax {
		return nil, fault.User(fault.Invalid, "err.detail.host.at_most_items_got", map[string]string{"most": fmt.Sprint(api.AccessCheckMax), "got": fmt.Sprint(len(p.Items))}, "at most %d items, got %d", api.AccessCheckMax, len(p.Items))
	}
	return m.Eval.CheckBatch(context.WithoutCancel(c.Ctx), c.Caller, p.Items)
}

func (m *Module) explainResource(_ context.Context, caller module.Caller, p *api.AccessExplainParams) (module.Resource, error) {
	name := p.Account
	if name == "" {
		name = caller.User
	}
	return module.OwnedResource(module.Account, name, name), nil
}

func (m *Module) explain(c module.TypedCall[api.AccessExplainParams]) (any, error) {
	p := c.Params
	subj := c.Caller
	if p.Account != "" && p.Account != subj.User {
		s, err := m.Lookup(c.Ctx, p.Account)
		if err != nil {
			return nil, err
		}
		s.Via = c.Caller.Via
		subj = s
	}
	dec, trace, err := m.Eval.ExplainAsk(context.WithoutCancel(c.Ctx), subj, p.NodeID, api.Op(p.Op), p.Resource, p.Params)
	if err != nil {
		return nil, err
	}
	return api.AccessExplainResult{
		Account:  subj.User,
		Op:       p.Op,
		Resource: p.Resource,
		Decision: dec,
		Trace:    trace,
	}, nil
}
