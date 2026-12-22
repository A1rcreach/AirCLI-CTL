package dispatch

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func hasScopedShow(op api.Op) bool {
	return op == api.OpReconcilePlan || op == api.OpReconcileStatus
}

// followUp evaluates Hub's follow-up verdicts (show/apply/adopt) using the
// outer Decide's PDP snapshot and already-loaded scope facts. It performs
// zero database reads and zero remote describes.
func (d *Dispatcher) followUp(snap authz.Snapshot, op api.Op, params any, res policy.Resource, execNode string) (module.HubDecision, error) {
	var hub module.HubDecision
	switch op {
	case api.OpReconcilePlan, api.OpReconcileStatus:
		showMeta, err := d.ClassOf(api.OpServiceShow)
		if err != nil {
			return hub, err
		}
		hub.Show = make(map[string]bool, len(res.AttrSets))
		allVisible := true
		for _, attrs := range res.AttrSets {
			name := attrs["name"]
			if name == "" {
				return hub, api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), fmt.Sprintf("%s: scope fact missing service name", op))
			}
			dec, _ := snap.Decide(authz.DecideRequest{
				Op:        api.OpServiceShow,
				Meta:      showMeta,
				Resource:  policy.WithAttrs(policy.Service, name, attrs),
				NodeID:    execNode,
				NodeLocal: true,
			})
			hub.Show[name] = dec.Allow
			if !dec.Allow {
				allVisible = false
			}
		}
		if p, _ := params.(*api.ReconcilePlanParams); p != nil && len(p.Services) > 0 {
			for _, name := range p.Services {
				if !hub.Show[name] {
					if op == api.OpReconcileStatus {
						return hub, fault.User(fault.NotFound, "err.detail.service.service_drift_state_reconciled_yet", map[string]string{"service": fmt.Sprint(name)}, "service %s has no drift state (not reconciled yet)", name)
					}
					return hub, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "service", "name": fmt.Sprint(name)}, "service %s is not registered", name)
				}
			}
		}
		if op == api.OpReconcilePlan && allVisible && len(res.AttrSets) > 0 {
			applyMeta, err := d.ClassOf(api.OpReconcileApply)
			if err != nil {
				return hub, err
			}
			dec, _ := snap.Decide(authz.DecideRequest{
				Op:        api.OpReconcileApply,
				Meta:      applyMeta,
				Resource:  policy.Resource{Kind: policy.Service, Name: "plan", AttrSets: res.AttrSets},
				NodeID:    execNode,
				NodeLocal: true,
			})
			hub.Apply = dec.Allow
		}
	case api.OpServiceCreate:
		if len(res.AttrSets) > 0 {
			adoptMeta, err := d.ClassOf(api.OpServiceAdopt)
			if err != nil {
				return hub, err
			}
			adoptRes := policy.WithAttrs(policy.Service, res.Name, res.AttrSets[len(res.AttrSets)-1])
			dec, _ := snap.Decide(authz.DecideRequest{
				Op:        api.OpServiceAdopt,
				Meta:      adoptMeta,
				Resource:  adoptRes,
				NodeID:    execNode,
				NodeLocal: true,
			})
			hub.Adopt = dec.Allow
		}
	}
	return hub, nil
}

func planIDOf(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var plan api.PlanResult
	if err := json.Unmarshal(raw, &plan); err != nil {
		return ""
	}
	return plan.ID
}

func planIDOfValue(v any) string {
	if pr, ok := v.(api.PlanResult); ok {
		return pr.ID
	}
	return ""
}

// dropRemotePlan cleans up a stored plan on Spoke after a failed request
// or an authorization change that withdrew plan issuance during execution.
func (d *Dispatcher) dropRemotePlan(ctx context.Context, caller module.Caller, req api.Request, grant module.Grant, id string) error {
	if id == "" || d.Node == nil {
		return api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), "remote plan drop is unavailable")
	}
	acting := actingControl(caller, grant.Decision, grant.Resource.Revision)
	acting.Control.DropPlan = id
	last := d.Node.ForwardOp(ctx, req.NodeID, api.Request{
		ID:     req.ID,
		Op:     api.OpReconcilePlan,
		Params: json.RawMessage(`{}`),
		NodeID: req.NodeID,
		Acting: acting,
	}, func(api.Response) bool { return true })
	if last.Error != nil {
		return last.Error
	}
	if !last.OK {
		return api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), "remote plan drop failed")
	}
	return nil
}
