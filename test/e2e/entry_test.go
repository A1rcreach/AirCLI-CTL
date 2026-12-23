package e2e_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/identity"
	ctlmodule "github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
)

// An entry's anonymous forms (here the web login) need no confirmation
// token: they are the user's explicit action. A signed-in account's web
// write still does.
func TestWebEntryFormsNeedNoConfirmation(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	call := func(c ctlmodule.Caller, op api.Op, params any) *api.Error {
		raw, _ := json.Marshal(params)
		var last api.Response
		w.CTL.Dispatcher.Dispatch(context.Background(), c, "rid", api.Request{ID: "1", Op: op, Params: raw, Contract: w.CTL.Dispatcher.Contract}, func(r api.Response) bool {
			last = r
			return true
		})
		return last.Error
	}
	// a wrong password: refused by the login itself, not for a missing confirmation
	if e := call(ctlmodule.Caller{Via: "web"}, api.OpIdentityLogin, api.LoginParams{Account: "alice", Password: "not the password"}); e == nil || e.Code != api.CodeDenied {
		t.Fatalf("anonymous web login: %+v", e)
	}
	if e := call(ctlmodule.Caller{User: "alice", Via: "web"}, api.OpSettingSystemSet, api.SettingSetParams{Key: "cert.notice_days", Value: []byte("30")}); e == nil || e.Code != api.CodeInvalid {
		t.Fatalf("signed-in web write without confirmation: %+v", e)
	}
}

// TestLoginFailureAuditedWithReason: failed web logins all answer the
// same; their audit results record the real reason (reason_code).
func TestLoginFailureAuditedWithReason(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	login := func(user, password string) *api.Error {
		raw, _ := json.Marshal(api.LoginParams{Account: user, Password: password})
		var last api.Response
		w.CTL.Dispatcher.Dispatch(context.Background(), ctlmodule.Caller{Via: "web"}, "rid-"+user, api.Request{ID: "1", Op: api.OpIdentityLogin, Params: raw}, func(r api.Response) bool {
			last = r
			return true
		})
		return last.Error
	}
	reason := func() string {
		t.Helper()
		d, err := sql.Open("sqlite", "file:"+w.CTLDBPath+"?mode=ro")
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		var rc string
		if err := d.QueryRow("SELECT reason_code FROM audit WHERE op=? AND phase='result' ORDER BY seq DESC LIMIT 1", string(api.OpIdentityLogin)).Scan(&rc); err != nil {
			t.Fatal(err)
		}
		return rc
	}
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "alice", Password: "a long enough password"}, nil)
	a := login("nobody", "a password")
	if got := reason(); got != identity.LoginNoAccount {
		t.Fatalf("unknown account audited as %q", got)
	}
	b := login("alice", "not the password")
	if got := reason(); got != identity.LoginBadPassword {
		t.Fatalf("wrong password audited as %q", got)
	}
	if a == nil || b == nil || a.Code != b.Code || a.Text.Key != b.Text.Key {
		t.Fatalf("the answers differ: %+v %+v", a, b)
	}
}
