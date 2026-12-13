package world

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	ctlmodule "github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	ctlport "github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

func revision(t *testing.T, w *World) int64 {
	t.Helper()
	var n int64
	if err := w.CTLDB.Read(context.Background(), func(tx ctlport.Tx) (err error) { n, err = tx.AuthzRevision(); return }); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestAuthzRevisionMovesWithEveryAuthzChange: every operation that changes
// what an account may do moves the authorization revision; an ordinary
// write does not.
func TestAuthzRevisionMovesWithEveryAuthzChange(t *testing.T) {
	w := New(t)
	w.Account("carol", "user", "")
	step := func(what string, op api.Op, params any, moves bool) {
		t.Helper()
		before := revision(t, w)
		w.Must("alice", op, params, nil)
		if after := revision(t, w); (after > before) != moves {
			t.Errorf("%s: revision %d -> %d", what, before, after)
		}
	}
	step("role create", api.OpPolicyRoleCreate, api.PolicyRoleParams{Name: "ops2", Rules: []api.RoleRule{{Ops: []string{"user.list"}}}}, true)
	step("role edit", api.OpPolicyRoleEdit, api.PolicyRoleEditParams{Name: "ops2", ExpectVersion: 1, Rules: []api.RoleRule{{Ops: []string{"group.list"}}}}, true)
	step("role rollback", api.OpPolicyRoleRollback, api.PolicyRoleRollbackParams{Name: "ops2", To: 1, ExpectVersion: 2}, true)
	step("role add", api.OpIdentityAccountRoleAdd, api.AccountRoleParams{Name: "carol", Role: "ops2"}, true)
	step("role remove", api.OpIdentityAccountRoleRemove, api.AccountRoleParams{Name: "carol", Role: "ops2"}, true)
	step("role delete", api.OpPolicyRoleDelete, api.NameParams{Name: "ops2"}, true)
	step("disable", api.OpIdentityAccountDisable, api.NameParams{Name: "carol"}, true)
	step("enable", api.OpIdentityAccountEnable, api.NameParams{Name: "carol"}, true)
	step("delete", api.OpIdentityAccountDelete, api.NameParams{Name: "carol"}, true)
	step("ordinary write", api.OpNotifyReadAll, api.Empty{}, false)
}

// TestRevokedStreamDisconnects: a stream decided on an older revision is
// decided again before its next message; one whose caller lost the
// permission ends with AIR-DENIED.
func TestRevokedStreamDisconnects(t *testing.T) {
	w := New(t)
	installPlain(t, w, "web") // something for bob's stream to start with
	_, _, done := w.Follow("bob", api.OpSystemEvents, api.EventsParams{Follow: true})
	// an unrelated authorization change keeps the stream
	w.Must("alice", api.OpPolicyRoleCreate, api.PolicyRoleParams{Name: "other", Rules: []api.RoleRule{{Ops: []string{"user.list"}}}}, nil)
	select {
	case err := <-done:
		t.Fatalf("an unrelated change ended the stream: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	r := roleShow(t, w, "user")
	w.Must("alice", api.OpPolicyRoleEdit, api.PolicyRoleEditParams{Name: "user", ExpectVersion: r.Role.Version, Rules: []api.RoleRule{{Ops: []string{"user.list"}}}}, nil)
	w.Must("alice", api.OpServiceRestart, api.NameParams{Name: "web"}, nil) // the next event
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "AIR-DENIED") || !strings.Contains(err.Error(), "withdrawn") {
			t.Fatalf("stream ended with %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the stream outlived its permission")
	}
}

// TestSessionHoldsNoPermissions: a session (and any resolved caller)
// carries only the account's name: the decision reads the account's
// roles from ctl.db, so roles a caller claims or held when it signed in
// do not count, and a role taken away applies to the next request.
func TestSessionHoldsNoPermissions(t *testing.T) {
	w := New(t)
	call := func(c ctlmodule.Caller, op api.Op, params any) *api.Response {
		raw, _ := json.Marshal(params)
		var last api.Response
		w.CTL.Dispatcher.Dispatch(context.Background(), c, "rid", api.Request{ID: "1", Op: op, Params: raw}, func(r api.Response) bool {
			last = r
			return true
		})
		return &last
	}
	// bob as resolved before he lost admin (he never had it): denied
	if r := call(ctlmodule.Caller{User: "bob", Roles: []string{"admin"}, Via: "cli"}, api.OpPolicyShow, api.Empty{}); r.Error == nil || r.Error.Code != api.CodeDenied {
		t.Fatalf("claimed roles counted: %+v", r)
	}
	// dora resolved as admin, demoted since: her next request is a user's
	w.Account("dora", "admin", "")
	stale := ctlmodule.Caller{User: "dora", Roles: []string{"admin"}, Via: "cli"}
	if r := call(stale, api.OpPolicyShow, api.Empty{}); r.Error != nil || r.AuthzRevision == 0 {
		t.Fatalf("admin read: %+v", r)
	}
	w.Must("alice", api.OpIdentityAccountRoleAdd, api.AccountRoleParams{Name: "dora", Role: "user"}, nil)
	w.Must("alice", api.OpIdentityAccountRoleRemove, api.AccountRoleParams{Name: "dora", Role: "admin"}, nil)
	if r := call(stale, api.OpPolicyShow, api.Empty{}); r.Error == nil || r.Error.Code != api.CodeDenied {
		t.Fatalf("a removed role still applied: %+v", r)
	}
	w.Must("alice", api.OpIdentityAccountDisable, api.NameParams{Name: "dora"}, nil)
	if r := call(stale, api.OpUserList, api.Empty{}); r.Error == nil || !strings.Contains(r.Error.Message, "disabled") {
		t.Fatalf("a disabled account was allowed: %+v", r)
	}
}
