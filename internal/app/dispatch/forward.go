package dispatch

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
)

// Requests the CTL service forwards for an account (api/forward.go): the
// CTL service decided; the daemon only checks the link.

// ctlLink reports whether a connection is the CTL service's link.
func (d *Dispatcher) ctlLink(s *Session, conn access.Subject) bool {
	return s.delegate && conn.User == access.CTLService
}

// acting turns a forwarded request into the subject of its account.
func (d *Dispatcher) acting(conn access.Subject, s *Session, req api.Request) (access.Subject, error) {
	if !d.ctlLink(s, conn) {
		return conn, api.Errorf(api.CodeDenied, "only the CTL service's link may act for an account")
	}
	if req.Token != "" {
		return conn, api.Errorf(api.CodeInvalid, "a forwarded request carries no token")
	}
	a := req.Acting
	if err := validate.UserName(a.User, "acting.user"); err != nil {
		return conn, api.AsError(err)
	}
	if a.Host != "" {
		if err := validate.UserName(a.Host, "acting.host"); err != nil {
			return conn, api.AsError(err)
		}
	}
	subj := access.Subject{UID: a.UID, PID: conn.PID, User: a.User, Host: a.Host, Delegate: access.CTLService}
	if a.Via == "" {
		return conn, api.Errorf(api.CodeInvalid, "a forwarded request must name its channel (acting.via)")
	}
	return subj, d.annotate(&subj, a.Via)
}

func web(via string) bool { return via == "web" || strings.HasPrefix(via, "web:") }

var scopes = map[string]access.Scope{api.ScopeFull: access.ScopeFull, api.ScopeOwn: access.ScopeOwn, api.ScopePublic: access.ScopePublic}

// granted takes the CTL service's decision: the resource is loaded for the
// handler, at the revision the CTL service authorized.
func (d *Dispatcher) granted(ctx context.Context, s access.Subject, def module.OpDef, params any, g api.Grant) (access.Request, access.Decision, error) {
	r := access.Request{Subject: s, Op: string(def.Op), Class: def.Class, Write: def.Effect.Write()}
	scope, ok := scopes[g.Scope]
	if !ok || g.Rule == "" {
		return r, access.Decision{}, api.Errorf(api.CodeInvalid, "acting.grant: want a rule and a scope (full, own or public)")
	}
	if def.Class == access.InternalOnly {
		return r, access.Decision{Allow: false, Rule: "default-deny", Reason: string(def.Op) + " is internal to the daemon"}, nil
	}
	if def.Class == access.LinkOnly {
		return r, access.Decision{Allow: false, Rule: "default-deny", Reason: string(def.Op) + " is sent by the CTL service itself, never for an account"}, nil
	}
	res, err := def.Resource(ctx, s, params)
	if err != nil {
		return r, access.Decision{}, err
	}
	res.Revision = g.Revision
	r.Resource = res
	return r, access.Decision{Allow: true, Rule: "ctl:" + g.Rule, Reason: g.Reason, Scope: scope}, nil
}

// describe answers access.describe: the facts policy needs about the
// target of an operation, for the account on the request.
func (d *Dispatcher) describe(ctx context.Context, s *Session, subj access.Subject, req api.Request, raw []byte, send func(api.Response) bool) bool {
	link := access.Decision{Rule: "builtin:ctl-link", Reason: "facts for the CTL service"}
	fail := func(decision string, e *api.Error) bool {
		d.audit(ctx, subj, req.Op, raw, link, decision, e, "")
		return send(api.Response{Error: e})
	}
	if req.Acting == nil {
		return fail("deny", api.Errorf(api.CodeDenied, "%s needs the account it describes for (acting)", req.Op))
	}
	var p api.DescribeParams
	if err := api.DecodeStrict(req.Params, &p); err != nil {
		return fail("invalid", api.AsError(err))
	}
	def, ok := d.defs[p.Op]
	spec, known := api.Ops[p.Op]
	if !ok || !known || p.Op == api.OpAccessDescribe {
		return fail("invalid", api.Errorf(api.CodeInvalid, "unknown operation %q", p.Op))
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
		return fail("allow", api.Errorf(api.CodeInternal, "encode: %v", err))
	}
	link.Allow = true
	d.audit(ctx, subj, req.Op, raw, link, "allow", nil, "")
	return send(api.Response{OK: true, Result: b})
}

func wireResource(r access.Resource) api.Resource {
	out := api.Resource{Kind: string(r.Kind), Name: r.Name, Owner: r.Owner, HostOwner: r.HostOwner, Revision: r.Revision}
	if r.Service != nil {
		f := wireFacts(*r.Service)
		out.Service = &f
	}
	if r.Proposed != nil {
		f := wireFacts(*r.Proposed)
		out.Proposed = &f
	}
	for _, f := range r.Services {
		out.Services = append(out.Services, wireFacts(f))
	}
	return out
}

func wireFacts(f service.Facts) api.ServiceFacts {
	return api.ServiceFacts{Name: f.Name, Kind: f.Kind, Origin: string(f.Origin), Backend: string(f.Backend), RunUser: f.RunUser,
		RunGroup: f.RunGroup, Hardening: f.Hardening, Approvals: f.Approvals, Plain: f.Plain, Revision: f.Revision}
}

// classes answers access.classes: the policy class of every operation,
// for the CTL service itself or local root (never for an account).
func (d *Dispatcher) classes(ctx context.Context, subj access.Subject, req api.Request, raw []byte, send func(api.Response) bool) bool {
	dec := access.Decision{Rule: "default-deny", Reason: "only the CTL service and local root list the classes"}
	if req.Acting == nil && (subj.User == access.CTLService || subj.User == access.Root) {
		dec = access.Decision{Allow: true, Rule: "builtin:ctl-link", Reason: "operation classes for the CTL service", Scope: access.ScopeFull}
	}
	if !dec.Allow {
		e := api.Errorf(api.CodeDenied, "%s: %s", req.Op, dec.Reason)
		d.audit(ctx, subj, req.Op, raw, dec, "deny", e, "")
		return send(api.Response{Error: e})
	}
	if err := api.DecodeStrict(req.Params, &api.Empty{}); err != nil {
		e := api.AsError(err)
		d.audit(ctx, subj, req.Op, raw, dec, "invalid", e, "")
		return send(api.Response{Error: e})
	}
	res := api.ClassesResult{Classes: map[string]string{}}
	for op, def := range d.defs {
		res.Classes[string(op)] = def.Class.String()
	}
	b, _ := json.Marshal(res)
	d.audit(ctx, subj, req.Op, raw, dec, "allow", nil, "")
	return send(api.Response{OK: true, Result: b})
}
