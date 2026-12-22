package dispatch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

func callerOfControl(a api.Acting) module.Caller {
	return module.Caller{User: a.Account, UID: a.UID, Via: a.Via}
}

func grantOfControl(c api.Control) policy.Decision {
	return policy.Decision{
		Allow: c.Allow, Rule: c.Rule, ReasonCode: c.ReasonCode, Detail: c.Detail,
		Revision: c.AuthzRevision, Fields: policy.FieldSetFromRule(c.Scope),
	}
}

func controlOf(dec policy.Decision, resourceRev int64) *api.Control {
	return &api.Control{
		Allow: dec.Allow, Rule: dec.Rule, ReasonCode: dec.ReasonCode, Detail: dec.Detail,
		Scope: dec.Fields.Slice(), AuthzRevision: dec.Revision, ResourceRevision: resourceRev,
	}
}

// Execute runs a Hub-authorized request on this node. It accepts only a
// tunnel request whose Acting.Control.allow is true, reloads local facts,
// stamps the describe-time revision, and runs the handler or the local
// daemon. It does not authorize.
func (d *Dispatcher) Execute(ctx context.Context, requestID string, req api.Request, send func(api.Response) bool) {
	fail := func(err error) {
		send(api.Response{ID: req.ID, Error: module.APIError(err), RequestID: requestID})
	}
	if req.Acting == nil || req.Acting.Control == nil || !req.Acting.Control.Allow {
		fail(api.ErrorText(api.CodeDenied, api.Detail("err.detail.ctl.s_internal", "value", fmt.Sprint(req.Op)), "spoke execute requires Acting.Control.allow"))
		return
	}
	if req.Acting.Control.DropPlan != "" {
		if req.Op != api.OpReconcilePlan {
			fail(api.ErrorText(api.CodeDenied, api.Detail("err.detail.ctl.s_internal", "value", fmt.Sprint(req.Op)), "spoke execute drops plans on reconcile.plan only"))
			return
		}
		if d.DropPlan == nil {
			fail(api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), "spoke execute cannot drop a plan"))
			return
		}
		d.DropPlan(req.Acting.Control.DropPlan)
		send(api.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{}`), RequestID: requestID})
		return
	}
	if !req.Op.NodeLocal() {
		fail(api.ErrorText(api.CodeDenied, api.Detail("err.detail.ctl.s_internal", "value", fmt.Sprint(req.Op)), "spoke execute runs NodeLocal operations only"))
		return
	}
	spec, known := api.Ops[req.Op]
	if !known {
		fail(api.ErrorText(api.CodeInvalid, api.Detail("err.detail.host.unknown_op", "op", fmt.Sprint(req.Op)), fmt.Sprintf("unknown operation %s", req.Op)))
		return
	}
	params := spec.New()
	if err := api.DecodeStrict(req.Params, params); err != nil {
		fail(err)
		return
	}
	caller := callerOfControl(*req.Acting)
	if d.Log != nil {
		d.Log.Info("spoke execute", "account", caller.User, "op", req.Op, "request_id", requestID)
	}
	nodeID := req.NodeID
	if nodeID == "" && d.Node != nil {
		nodeID = d.Node.LocalID()
	}
	ctx = module.WithNode(port.WithRequest(ctx, requestID), nodeID)
	res, err := d.Reload(ctx, caller, req.Op, params, req.Params, req.Acting.Control.ResourceRevision)
	if err != nil {
		fail(err)
		return
	}
	dec := grantOfControl(*req.Acting.Control)
	hub := module.HubDecision{
		Adopt: req.Acting.Control.Adopt,
		Apply: req.Acting.Control.Apply,
		Show:  req.Acting.Control.Show,
	}
	grant := module.Grant{Decision: dec, Resource: res, Hub: hub}
	def, local := d.Ops[req.Op]
	d.runLocal(ctx, caller, requestID, req, def, local, dec, grant, params, send)
}

// DescribeLocal answers StreamDescribe: facts only, no Authorize.
func (d *Dispatcher) DescribeLocal(ctx context.Context, p api.NodeDescribeParams) (api.NodeDescribed, error) {
	one := func(op api.Op, raw json.RawMessage) (api.NodeDescribed, error) {
		if !op.NodeLocal() {
			return api.NodeDescribed{}, api.ErrorText(api.CodeDenied, api.Detail("err.detail.ctl.s_internal", "value", fmt.Sprint(op)), fmt.Sprintf("%s: describe is NodeLocal only", op))
		}
		spec, ok := api.Ops[op]
		if !ok {
			return api.NodeDescribed{}, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.host.unknown_op", "op", fmt.Sprint(op)), fmt.Sprintf("unknown operation %s", op))
		}
		params := spec.New()
		if len(raw) > 0 {
			if err := api.DecodeStrict(raw, params); err != nil {
				return api.NodeDescribed{}, err
			}
		}
		_, res, err := d.LoadLocal(ctx, module.Caller{}, op, params, raw)
		if err != nil {
			return api.NodeDescribed{}, err
		}
		return describedOf(op, res), nil
	}
	if len(p.Many) > 0 {
		out := api.NodeDescribed{Many: make([]api.NodeDescribed, 0, len(p.Many))}
		for _, ask := range p.Many {
			item, err := one(ask.Op, ask.Params)
			if err != nil {
				return api.NodeDescribed{}, err
			}
			out.Many = append(out.Many, item)
		}
		return out, nil
	}
	return one(p.Op, p.Params)
}

// runLocal executes on this node after Decide (Hub local) or Execute
// (Spoke): reload already happened; handler or Daemon.Forward.
func (d *Dispatcher) runLocal(ctx context.Context, caller module.Caller, requestID string, req api.Request, def module.OpDef, local bool, dec policy.Decision, grant module.Grant, params any, send func(api.Response) bool) {
	if !local {
		last, err := d.Daemon.Forward(ctx, caller, grant.Decision, grant.Resource.Revision, req, send)
		if err != nil {
			send(api.Response{ID: req.ID, Error: module.APIError(err), RequestID: requestID})
			return
		}
		if last.Error != nil {
			send(api.Response{ID: req.ID, Error: last.Error, RequestID: requestID})
			return
		}
		last.ID, last.RequestID = req.ID, requestID
		send(last)
		return
	}
	emit := func(res any) error {
		if err := api.Ops[req.Op].Conforms(req.Op, res); err != nil {
			return err
		}
		raw, err := crop(res, grant.Decision.Fields)
		if err != nil {
			return err
		}
		if !send(api.Response{ID: req.ID, OK: true, Result: raw, RequestID: requestID, More: true, AuthzRevision: dec.Revision}) {
			return errors.New("client gone")
		}
		return nil
	}
	call := &module.Call{Ctx: ctx, Caller: caller, Grant: grant, RequestID: requestID, Params: params, Emit: emit, NodeID: module.NodeOf(ctx)}
	if next := module.InboundOf(ctx); next != nil && api.Ops[req.Op].Session {
		call.Recv = func() (api.SessionInput, error) {
			raw, err := next()
			if err != nil {
				return api.SessionInput{}, err
			}
			return api.ReadSessionInput(raw)
		}
	}
	res, err := d.safe(def.Handler, call)
	if a, ok := res.(module.Audited); ok {
		res = a.Result
	}
	if err == nil {
		err = api.Ops[req.Op].Conforms(req.Op, res)
	}
	var raw json.RawMessage
	if err == nil {
		raw, err = crop(res, grant.Decision.Fields)
	}
	if err != nil {
		send(api.Response{ID: req.ID, Error: module.APIError(err), RequestID: requestID})
		return
	}
	send(api.Response{ID: req.ID, OK: true, Result: raw, RequestID: requestID, AuthzRevision: dec.Revision})
}
