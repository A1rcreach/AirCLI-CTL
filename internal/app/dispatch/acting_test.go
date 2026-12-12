package dispatch

import (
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

// acting is a forwarded request's account with an admin grant.
func acting(user, via string) map[string]any {
	return map[string]any{"user": user, "via": via, "grant": map[string]any{"rule": "builtin:admin", "reason": "admin", "scope": "full"}}
}

// The CTL service's link acts for the named account per request; the
// audit record names the account, the CTL service and its rule; local
// root cannot send an acting account.
func TestActingResolvedPerRequest(t *testing.T) {
	f := setup(t, 1000)
	link := session(t, f, ctlUID)
	if !link.Delegate() {
		t.Fatal("the CTL service's link not recognized")
	}
	for _, as := range []string{"alice", "bob"} {
		r := f.call(t, link, map[string]any{"id": "1", "op": "identity.whoami", "params": map[string]any{}, "acting": acting(as, "web")})
		var who api.WhoamiResult
		if !r[0].OK || json.Unmarshal(r[0].Result, &who) != nil || who.User != as {
			t.Fatalf("as %s: %+v", as, r[0])
		}
		if e := f.lastAudit(t); e.User != as || e.Delegate != "ctl-service" || e.Via != "web" || e.Rule != "ctl:builtin:admin" {
			t.Fatalf("audit %+v", e)
		}
	}
	root := session(t, f, 0)
	r := f.call(t, root, map[string]any{"id": "1", "op": "identity.whoami", "params": map[string]any{}, "acting": acting("alice", "cli")})
	if r[0].OK || r[0].Error.Code != api.CodeDenied {
		t.Fatalf("root acting: %+v", r[0])
	}
	if e := f.lastAudit(t); e.Decision != "deny" || e.User != "root" {
		t.Fatalf("audit %+v", e)
	}
}

// A write forwarded for the web runs only with the confirmation of its
// tier; local root confirms on the client.
func TestConfirmOnWebRequests(t *testing.T) {
	cases := []struct {
		name    string
		uid     uint32
		via     string
		confirm string
		ok      bool
	}{
		{"web without confirm", ctlUID, "web", "", false},
		{"web with the click tier", ctlUID, "web", "click:secret.delete", false},
		{"web hold-confirmed", ctlUID, "web", "hold:secret.delete", true},
		{"cli through the CTL service", ctlUID, "cli", "", true},
		{"local root without confirm", 0, "", "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := setup(t, 1000)
			withConfirmOp(f)
			req := map[string]any{"id": "1", "op": "secret.delete", "params": map[string]any{"name": "x"}}
			if c.via != "" {
				req["acting"] = acting("alice", c.via)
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

// One account cannot hold more than MaxPerRepresented requests in flight
// over the link.
func TestPerRepresentedLimit(t *testing.T) {
	f := setup(t, 1000)
	f.d.MaxPerRepresented = 1
	release, ok := f.d.acquire("alice")
	if !ok {
		t.Fatal("first slot refused")
	}
	req := map[string]any{"id": "1", "op": "identity.whoami", "params": map[string]any{}, "acting": acting("alice", "web")}
	if r := f.call(t, session(t, f, ctlUID), req); r[0].OK || r[0].Error.Code != api.CodeDenied {
		t.Fatalf("over limit: %+v", r[0])
	}
	release()
	if r := f.call(t, session(t, f, ctlUID), req); !r[0].OK {
		t.Fatalf("after release: %+v", r[0])
	}
}
