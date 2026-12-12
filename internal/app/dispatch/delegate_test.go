package dispatch

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
)

func withConfirmOp(f *fixture) {
	f.d.defs[api.OpSecretDelete] = module.OpDef{Op: api.OpSecretDelete, Class: access.PublicRead, Effect: module.Local, Confirm: module.ConfirmHold,
		Resource: module.NoResource, Handler: func(*module.Call) (any, error) { f.calls++; return api.OpResult{}, nil }}
}

// A delegate connection acts for the named user per request; the audit
// record names both; any other connection naming as is denied.
func TestDelegatedRequestResolvedPerRequest(t *testing.T) {
	f := setup(t, 1000)
	web := session(t, f, delegateUID)
	if !web.Delegate() {
		t.Fatal("delegate connection not recognized")
	}
	for _, as := range []string{"alice", "bob"} {
		r := f.call(t, web, map[string]any{"id": "1", "op": "identity.whoami", "params": map[string]any{}, "token": as, "via": "web"})
		var who api.WhoamiResult
		if !r[0].OK || json.Unmarshal(r[0].Result, &who) != nil || who.User != as {
			t.Fatalf("as %s: %+v", as, r[0])
		}
		if e := f.lastAudit(t); e.User != as || e.Delegate != "ctl-service" || e.Via != "web" {
			t.Fatalf("audit %+v", e)
		}
	}
	plain := session(t, f, 1000)
	r := f.call(t, plain, map[string]any{"id": "1", "op": "identity.whoami", "params": map[string]any{}, "token": "alice", "via": "web"})
	if r[0].OK || r[0].Error.Code != api.CodeDenied {
		t.Fatalf("non-delegate as: %+v", r[0])
	}
	if e := f.lastAudit(t); e.Decision != "deny" || e.User != "tester" {
		t.Fatalf("audit %+v", e)
	}
}

// A sensitive op on a delegated request runs only with confirm equal to
// the op name; a direct connection confirms on the client.
func TestConfirmOnDelegatedRequests(t *testing.T) {
	cases := []struct {
		name    string
		uid     uint32
		as      string
		confirm string
		ok      bool
	}{
		{"web without confirm", delegateUID, "alice", "", false},
		{"web with the click tier", delegateUID, "alice", "click:secret.delete", false},
		{"web hold-confirmed", delegateUID, "alice", "hold:secret.delete", true},
		{"direct without confirm", 1000, "", "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := setup(t, 1000)
			withConfirmOp(f)
			req := map[string]any{"id": "1", "op": "secret.delete", "params": map[string]any{"name": "x"}}
			if c.as != "" {
				req["token"], req["via"] = c.as, "web"
			}
			if c.confirm != "" {
				req["confirm"] = c.confirm
			}
			r := f.call(t, session(t, f, c.uid), req)
			if r[0].OK != c.ok || c.ok != (f.calls == 1) {
				t.Fatalf("ok=%v calls=%d %+v", r[0].OK, f.calls, r[0].Error)
			}
			if !c.ok && r[0].Error.Code != api.CodeInvalid {
				t.Fatalf("code %s", r[0].Error.Code)
			}
		})
	}
}

// One represented user cannot hold more than MaxPerRepresented requests
// in flight across delegate connections.
func TestPerRepresentedLimit(t *testing.T) {
	f := setup(t, 1000)
	f.d.MaxPerRepresented = 1
	release, ok := f.d.acquire("alice")
	if !ok {
		t.Fatal("first slot refused")
	}
	req := map[string]any{"id": "1", "op": "identity.whoami", "params": map[string]any{}, "token": "alice", "via": "web"}
	if r := f.call(t, session(t, f, delegateUID), req); r[0].OK || r[0].Error.Code != api.CodeDenied {
		t.Fatalf("over limit: %+v", r[0])
	}
	release()
	if r := f.call(t, session(t, f, delegateUID), req); !r[0].OK {
		t.Fatalf("after release: %+v", r[0])
	}
	_ = context.Background
}
