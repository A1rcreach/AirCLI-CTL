package world

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	ctlmodule "github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
)

// An entry's anonymous forms (here the web login) need no confirmation
// token: they are the user's explicit action. A signed-in account's web
// write still does.
func TestWebEntryFormsNeedNoConfirmation(t *testing.T) {
	w := New(t)
	call := func(c ctlmodule.Caller, op api.Op, params any) *api.Error {
		raw, _ := json.Marshal(params)
		var last api.Response
		w.CTL.Dispatcher.Dispatch(context.Background(), c, "rid", api.Request{ID: "1", Op: op, Params: raw}, func(r api.Response) bool {
			last = r
			return true
		})
		return last.Error
	}
	// a wrong password: refused by the login itself, not for a missing confirmation
	if e := call(ctlmodule.Caller{Via: "web"}, api.OpIdentityLogin, api.LoginParams{User: "alice", Password: "not the password"}); e == nil || e.Code != api.CodeDenied {
		t.Fatalf("anonymous web login: %+v", e)
	}
	if e := call(ctlmodule.Caller{User: "alice", Roles: []string{"admin"}, Via: "web"}, api.OpNotifyReadAll, api.Empty{}); e == nil || e.Code != api.CodeInvalid {
		t.Fatalf("signed-in web write without confirmation: %+v", e)
	}
}
