package dispatch

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Requests the control service forwards for an account (api/forward.go): the
// control service decided; the host agent only checks the link.

// ctlLink reports whether a connection is the control service's link.
func (d *Dispatcher) ctlLink(s *Session, conn access.Subject) bool {
	return s.delegate && conn.User == access.CTLService
}

// acting turns a forwarded request into the subject of its account.
func (d *Dispatcher) acting(conn access.Subject, s *Session, req api.Request) (access.Subject, error) {
	if !d.ctlLink(s, conn) {
		return conn, api.ErrorText(api.CodeDenied, api.Detail("err.detail.identity.forward_link"), "only the control service's link may act for an account")
	}
	if req.Token != "" {
		return conn, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.host.forward_token"), "a forwarded request carries no token")
	}
	a := req.Acting
	if err := validate.UserName(a.Account, "acting.user"); err != nil {
		return conn, api.AsError(err)
	}
	if a.Host != "" {
		if err := validate.UserName(a.Host, "acting.host"); err != nil {
			return conn, api.AsError(err)
		}
	}
	subj := access.Subject{UID: a.UID, PID: conn.PID, User: a.Account, Host: a.Host, Delegate: access.CTLService}
	if a.Via == "" {
		return conn, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.host.forward_via"), "a forwarded request must name its channel (acting.via)")
	}
	return subj, d.annotate(&subj, a.Via)
}

var scopes = map[string]access.Scope{api.ScopeFull: access.ScopeFull, api.ScopeOwn: access.ScopeOwn, api.ScopePublic: access.ScopePublic}

// granted takes the control service's decision: the resource is loaded for the
// handler, at the revision the control service authorized.
func (d *Dispatcher) granted(ctx context.Context, s access.Subject, def module.OpDef, params any, g api.Grant) (access.Request, access.Decision, error) {
	r := access.Request{Subject: s, Op: string(def.Op), Class: def.Class, Write: def.Effect.Write()}
	scope, ok := scopes[g.Scope]
	if !ok || g.Rule == "" {
		return r, access.Decision{}, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.access.forward_grant"), "acting.grant: want a rule and a scope (full, own or public)")
	}
	if def.Class == access.Internal {
		return r, access.Decision{Allow: false, Rule: "builtin/deny", ReasonCode: access.ReasonInternalOnly, Detail: string(def.Op) + " is sent by the control service itself, never for an account"}, nil
	}
	res, err := def.Resource(ctx, s, params)
	if err != nil {
		return r, access.Decision{}, err
	}
	res.Revision = g.Revision
	r.Resource = res
	return r, access.Decision{Allow: true, Rule: g.Rule, ReasonCode: g.ReasonCode, Detail: g.Detail, Scope: scope}, nil
}

// describe answers state.target: the facts policy needs about the
// target of an operation, for the account on the request.
func (d *Dispatcher) describe(ctx context.Context, s *Session, subj access.Subject, req api.Request, raw []byte, send func(api.Response) bool) bool {
	link := access.Decision{Rule: "builtin/control-service", ReasonCode: access.ReasonControlService, Detail: "facts for the control service"}
	fail := func(decision string, e *api.Error) bool {
		return send(api.Response{Error: d.audit(ctx, subj, req.Op, raw, link, decision, e, "")})
	}
	if req.Acting == nil {
		return fail("deny", api.ErrorText(api.CodeDenied, api.Detail("err.detail.identity.forward_acting", "op", fmt.Sprint(req.Op)), fmt.Sprintf("%s needs the account it describes for (acting)", req.Op)))
	}
	var p api.DescribeParams
	if err := api.DecodeStrict(req.Params, &p); err != nil {
		return fail("invalid", api.AsError(err))
	}
	def, ok := d.defs[p.Op]
	spec, known := api.Ops[p.Op]
	if !ok || !known || p.Op == api.OpStateTarget {
		return fail("invalid", api.ErrorText(api.CodeInvalid, api.Detail("err.detail.host.unknown_op", "op", fmt.Sprint(p.Op)), fmt.Sprintf("unknown operation %q", p.Op)))
	}
	params := spec.New()
	if spec.Sensitive {
		defer clear(p.Params)
	}
	if err := api.DecodeStrict(p.Params, params); err != nil {
		return fail("invalid", api.AsError(err))
	}
	var res access.Resource
	err := func() (err error) {
		defer d.recovered(ctx, string(p.Op), &err)
		res, err = def.Resource(ctx, subj, params)
		return err
	}()
	if err != nil {
		return fail("invalid", toAPI(err))
	}
	b, err := json.Marshal(api.Described{Class: def.Class.String(), Resource: wireResource(res)})
	if err != nil {
		return fail("allow", api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), fmt.Sprintf("encode: %v", err)))
	}
	link.Allow = true
	if e := d.audit(ctx, subj, req.Op, raw, link, "allow", nil, ""); e != nil {
		return send(api.Response{Error: e})
	}
	return send(api.Response{OK: true, Result: b})
}

func wireResource(r access.Resource) api.Resource {
	return api.Resource{Kind: string(r.Kind), Name: r.Name, Owner: r.Owner, HostOwner: r.HostOwner, Revision: r.Revision}
}

// classes answers state.classes: the policy class of every operation,
// for the control service itself or local root (never for an account).
func (d *Dispatcher) classes(ctx context.Context, subj access.Subject, req api.Request, raw []byte, send func(api.Response) bool) bool {
	dec := access.Decision{Rule: "builtin/deny", ReasonCode: access.ReasonNotReachable, Detail: "only the control service and local root list the classes"}
	if req.Acting == nil && (subj.User == access.CTLService || subj.User == access.Root) {
		dec = access.Decision{Allow: true, Rule: "builtin/control-service", ReasonCode: access.ReasonControlService, Detail: "operation classes for the control service", Scope: access.ScopeFull}
	}
	if !dec.Allow {
		e := denied(req.Op, dec)
		return send(api.Response{Error: d.audit(ctx, subj, req.Op, raw, dec, "deny", e, "")})
	}
	if err := api.DecodeStrict(req.Params, &api.Empty{}); err != nil {
		e := api.AsError(err)
		return send(api.Response{Error: d.audit(ctx, subj, req.Op, raw, dec, "invalid", e, "")})
	}
	res := api.ClassesResult{Classes: map[string]string{}}
	for op, def := range d.defs {
		res.Classes[string(op)] = def.Class.String()
	}
	b, _ := json.Marshal(res)
	if e := d.audit(ctx, subj, req.Op, raw, dec, "allow", nil, ""); e != nil {
		return send(api.Response{Error: e})
	}
	return send(api.Response{OK: true, Result: b})
}
