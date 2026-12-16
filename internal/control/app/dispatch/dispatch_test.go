package dispatch

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

type memAudit struct{ records []audit.Record }

func (a *memAudit) Append(_ context.Context, r audit.Record) (int64, error) {
	a.records = append(a.records, r)
	return int64(len(a.records)), nil
}

type allowAll struct{}

func (allowAll) Authorize(context.Context, module.Caller, api.Op, policy.Class, policy.Resource) (policy.Decision, error) {
	return policy.Decision{Allow: true, Rule: "builtin/allow", Detail: "allowed", ReasonCode: "role"}, nil
}
func (allowAll) Revision(context.Context) (int64, error) { return 1, nil }

type denyAll struct{}

func (denyAll) Authorize(context.Context, module.Caller, api.Op, policy.Class, policy.Resource) (policy.Decision, error) {
	return policy.Decision{Rule: "builtin/deny", Detail: "no", ReasonCode: "deny"}, nil
}
func (denyAll) Revision(context.Context) (int64, error) { return 1, nil }

func run(d *Dispatcher, caller module.Caller, req api.Request) (api.Response, []audit.Record) {
	a := d.Audit.(*memAudit)
	before := len(a.records)
	var last api.Response
	d.Dispatch(context.Background(), caller, "req-1", req, func(r api.Response) bool { last = r; return true })
	return last, a.records[before:]
}

func TestSensitiveLoginProjectionDropsPassword(t *testing.T) {
	handlerCalls := 0
	d := &Dispatcher{
		Ops: map[api.Op]module.OpDef{
			api.OpIdentityLogin: {
				Op: api.OpIdentityLogin, Class: policy.Anonymous, Effect: module.Write, Confirm: api.ConfirmStandard,
				Resource: module.NoResource,
				Handler: func(*module.Call) (any, error) {
					handlerCalls++
					return api.LoginResult{Token: "t", Account: "alice"}, nil
				},
			},
		},
		Authz: allowAll{}, Audit: &memAudit{}, Contract: "fp",
	}
	raw := []byte(`{"account":"alice","password":"hunter2","totp":"123456"}`)
	res, records := run(d, module.Caller{Via: "web"}, api.Request{ID: "1", Op: api.OpIdentityLogin, Params: raw})
	if !res.OK || handlerCalls != 1 {
		t.Fatalf("login response = %+v calls=%d", res, handlerCalls)
	}
	var intent *audit.Record
	for i := range records {
		if records[i].Phase == audit.Intent {
			intent = &records[i]
		}
	}
	if intent == nil {
		t.Fatal("no intent record")
	}
	if strings.Contains(intent.Body, "hunter2") || strings.Contains(intent.Body, "123456") {
		t.Fatalf("password leaked into audit body: %s", intent.Body)
	}
	if !strings.Contains(intent.Body, "alice") {
		t.Fatalf("safe account missing from body: %s", intent.Body)
	}
	if intent.Request != sha256hex.Sum([]byte(intent.Body)) {
		t.Fatalf("request digest is not the hash of the saved body")
	}
}

func TestSensitiveDenyKeepsProjection(t *testing.T) {
	d := &Dispatcher{
		Ops: map[api.Op]module.OpDef{
			api.OpIdentityLogin: {
				Op: api.OpIdentityLogin, Class: policy.Anonymous, Effect: module.Write, Confirm: api.ConfirmStandard,
				Resource: module.NoResource,
				Handler:  func(*module.Call) (any, error) { t.Fatal("handler must not run"); return nil, nil },
			},
		},
		Authz: denyAll{}, Audit: &memAudit{}, Contract: "fp",
	}
	res, records := run(d, module.Caller{Via: "cli"}, api.Request{
		ID: "1", Op: api.OpIdentityLogin, Params: []byte(`{"account":"bob","password":"pw"}`),
	})
	if res.OK || res.Error == nil || res.Error.Code != api.CodeDenied {
		t.Fatalf("expected deny, got %+v", res)
	}
	var intent *audit.Record
	for i := range records {
		if records[i].Phase == audit.Intent {
			intent = &records[i]
		}
	}
	if intent == nil || intent.Decision != "deny" {
		t.Fatalf("intent = %+v", intent)
	}
	if strings.Contains(intent.Body, "pw") {
		t.Fatalf("password leaked on deny: %s", intent.Body)
	}
	if !strings.Contains(intent.Body, "bob") {
		t.Fatalf("safe fields dropped on deny: %s", intent.Body)
	}
}

func TestContractMismatchStillProjectsSensitiveParams(t *testing.T) {
	d := &Dispatcher{
		Ops: map[api.Op]module.OpDef{
			api.OpIdentityPasswd: {
				Op: api.OpIdentityPasswd, Class: policy.OwnerOrAdmin, Effect: module.Write, Confirm: api.ConfirmStandard,
				Resource: func(_ context.Context, _ module.Caller, params any) (policy.Resource, error) {
					return policy.Resource{Kind: policy.Account, Name: params.(*api.PasswdParams).Account}, nil
				},
				Handler: func(*module.Call) (any, error) { t.Fatal("must not run"); return nil, nil },
			},
		},
		Authz: allowAll{}, Audit: &memAudit{}, Contract: "expected-fp",
	}
	res, records := run(d, module.Caller{User: "alice", Via: "web"}, api.Request{
		ID: "1", Op: api.OpIdentityPasswd, Params: []byte(`{"account":"alice","password":"new-secret"}`),
		Contract: "stale-fp", Confirm: "standard:identity.passwd",
	})
	if res.OK || res.Error == nil || res.Error.Code != api.CodeContract {
		t.Fatalf("expected contract error, got %+v", res)
	}
	var intent *audit.Record
	for i := range records {
		if records[i].Phase == audit.Intent {
			intent = &records[i]
		}
	}
	if intent == nil {
		t.Fatal("no intent")
	}
	if strings.Contains(intent.Body, "new-secret") {
		t.Fatalf("password leaked on contract mismatch: %s", intent.Body)
	}
	if !strings.Contains(intent.Body, "alice") {
		t.Fatalf("safe account missing on contract mismatch: %s", intent.Body)
	}
}

func TestNonSensitiveHashesRawParams(t *testing.T) {
	d := &Dispatcher{
		Ops: map[api.Op]module.OpDef{
			api.OpIdentityWhoami: {
				Op: api.OpIdentityWhoami, Class: policy.Self, Effect: module.Read,
				Resource: module.NoResource,
				Handler:  func(*module.Call) (any, error) { return api.WhoamiResult{Account: "alice"}, nil },
			},
		},
		Authz: allowAll{}, Audit: &memAudit{}, Contract: "fp",
	}
	params := json.RawMessage(`{}`)
	res, records := run(d, module.Caller{User: "alice", Via: "cli"}, api.Request{ID: "1", Op: api.OpIdentityWhoami, Params: params})
	if !res.OK {
		t.Fatalf("whoami failed: %+v", res)
	}
	var intent *audit.Record
	for i := range records {
		if records[i].Phase == audit.Intent {
			intent = &records[i]
		}
	}
	if intent == nil || intent.Body != "" {
		t.Fatalf("non-sensitive intent should have empty body: %+v", intent)
	}
	if intent.Request != sha256hex.Sum(params) {
		t.Fatalf("digest = %s want %s", intent.Request, sha256hex.Sum(params))
	}
}
