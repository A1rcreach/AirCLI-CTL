// Package dispatch is the control plane's single exit for every request:
// decode strictly, decide authorization once, write the audit intent
// (refusing the request when it cannot be written), run the handler and
// write the audit result.
package dispatch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Auditor appends audit records.
type Auditor interface {
	Append(ctx context.Context, r audit.Record) (int64, error)
}

// Decision is an authorization decision and the rule that made it.
type Decision struct {
	Allow  bool
	Rule   string
	Reason string
}

// Authorizer decides whether caller may run def (the authorization
// module; rewritten in step 2 of the refactor plan).
type Authorizer interface {
	Authorize(ctx context.Context, caller module.Caller, def module.OpDef, params any) (Decision, error)
}

// DenyAll refuses every operation: the authorizer of a control plane
// whose policy module is not assembled yet.
type DenyAll struct{}

// Authorize refuses.
func (DenyAll) Authorize(context.Context, module.Caller, module.OpDef, any) (Decision, error) {
	return Decision{Rule: "default-deny", Reason: "no authorization policy is assembled"}, nil
}

// Dispatcher runs requests through the op table.
type Dispatcher struct {
	Ops   map[api.Op]module.OpDef
	Authz Authorizer
	Audit Auditor
}

// Dispatch runs one request for caller. requestID is the CTL service's id
// of the request (the same id goes to the daemon in a plan and into its
// exec_log).
func (d *Dispatcher) Dispatch(ctx context.Context, caller module.Caller, requestID string, req api.Request) api.Response {
	sum := sha256.Sum256(req.Params)
	intent := audit.Record{Phase: audit.Intent, RequestID: requestID, User: caller.User, Via: caller.Via, Op: string(req.Op), Request: hex.EncodeToString(sum[:])}
	fail := func(err error) api.Response {
		return api.Response{ID: req.ID, Error: api.AsError(err), RequestID: requestID}
	}
	def, known := d.Ops[req.Op]
	var params any
	var decideErr error
	switch {
	case !known:
		intent.Decision, decideErr = "invalid", api.Errorf(api.CodeInvalid, "unknown operation %s", req.Op)
	default:
		params = def.Params()
		if err := api.DecodeStrict(req.Params, params); err != nil {
			intent.Decision, decideErr = "invalid", err
			break
		}
		dec, err := d.Authz.Authorize(ctx, caller, def, params)
		if err != nil {
			intent.Decision, decideErr = "invalid", err
			break
		}
		intent.Rule, intent.Reason = dec.Rule, dec.Reason
		intent.Decision = "allow"
		if !dec.Allow {
			intent.Decision, decideErr = "deny", api.Errorf(api.CodeDenied, "denied: %s", dec.Reason)
		}
	}
	// fail-closed: no intent record, no request (reads included)
	if _, err := d.Audit.Append(ctx, intent); err != nil {
		return fail(api.Errorf(api.CodeInternal, "audit unavailable: request refused"))
	}
	var res any
	call := &module.Call{Ctx: ctx, Caller: caller, RequestID: requestID, Params: params}
	err := decideErr
	if err == nil {
		res, err = def.Handler(call)
	}
	result := audit.Record{Phase: audit.Result, RequestID: requestID, User: caller.User, Via: caller.Via, Op: string(req.Op),
		Request: intent.Request, Outcome: "ok", ExecSeq: call.ExecSeq}
	if err != nil {
		result.Outcome, result.Code = "error", string(Code(err))
	}
	if _, aerr := d.Audit.Append(ctx, result); aerr != nil && err == nil {
		// the change is done; the caller learns its record is missing
		err = api.Errorf(api.CodeInternal, "the operation ran but its audit result could not be written")
	}
	if err != nil {
		return fail(asAPI(err))
	}
	return reply(req.ID, requestID, res)
}

// Code maps an error to its wire code.
func Code(err error) api.Code { return asAPI(err).Code }

func asAPI(err error) *api.Error {
	var e *api.Error
	if errors.As(err, &e) {
		return e
	}
	code := map[fault.Kind]api.Code{fault.Invalid: api.CodeInvalid, fault.Unsafe: api.CodeUnsafe, fault.Denied: api.CodeDenied,
		fault.NotFound: api.CodeNotFound, fault.Conflict: api.CodeConflict, fault.Unsupported: api.CodeUnsupported,
		fault.Unit: api.CodeUnit, fault.Exec: api.CodeExec}[fault.KindOf(err)]
	if code == "" {
		code = api.CodeInternal
	}
	return &api.Error{Code: code, Message: err.Error()}
}

func reply(id, requestID string, res any) api.Response {
	raw, err := json.Marshal(res)
	if err != nil {
		return api.Response{ID: id, Error: api.Errorf(api.CodeInternal, "encode result: %v", err), RequestID: requestID}
	}
	return api.Response{ID: id, OK: true, Result: raw, RequestID: requestID}
}
