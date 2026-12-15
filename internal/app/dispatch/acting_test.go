package dispatch

import (
	"encoding/json"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// acting is a forwarded request's account with an admin grant.
func acting(user, via string) map[string]any {
	return map[string]any{"account": user, "via": via, "grant": map[string]any{"rule": "builtin/admin", "reason_code": "admin", "detail": "admin", "scope": "full"}}
}

// The control service's link acts for the named account per request; the
// audit record names the account, the control service and its rule; local
// root cannot send an acting account.
func TestActingResolvedPerRequest(t *testing.T) {
	f := setup(t, 1000)
	link := session(t, f, ctlUID)
	if !link.Delegate() {
		t.Fatal("the control service's link not recognized")
	}
	for _, as := range []string{"alice", "bob"} {
		r := f.call(t, link, map[string]any{"id": "1", "op": "identity.whoami", "params": map[string]any{}, "acting": acting(as, "web")})
		var who api.WhoamiResult
		if !r[0].OK || json.Unmarshal(r[0].Result, &who) != nil || who.Account != as {
			t.Fatalf("as %s: %+v", as, r[0])
		}
		if e := f.lastAudit(t); e.Account != as || e.Delegate != "control-service" || e.Via != "web" || e.Rule != "builtin/admin" {
			t.Fatalf("audit %+v", e)
		}
	}
	root := session(t, f, 0)
	r := f.call(t, root, map[string]any{"id": "1", "op": "identity.whoami", "params": map[string]any{}, "acting": acting("alice", "cli")})
	if r[0].OK || r[0].Error.Code != api.CodeDenied {
		t.Fatalf("root acting: %+v", r[0])
	}
	if e := f.lastAudit(t); e.Decision != "deny" || e.Account != "root" {
		t.Fatalf("audit %+v", e)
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
