package world

import (
	"encoding/json"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
)

// TestForwardedGrant: the control service describes the target, decides, and
// forwards the request with its grant; the host agent only checks the link
// and the revision the control service authorized.
func TestForwardedGrant(t *testing.T) {
	w := New(t)
	ctl := w.ctl.Name
	alice, _ := w.Accounts.User("alice")
	acting := func(g api.Grant) apiclient.Envelope {
		return apiclient.Envelope{Acting: &api.Acting{Account: "alice", UID: alice.UID, Host: "alice", Via: "cli", Grant: g}}
	}
	create := api.AptInstallParams{Package: "jq"}
	params, _ := json.Marshal(create)
	var described api.Described
	if err := w.AsWith(ctl, acting(api.Grant{}), api.OpStateTarget, api.DescribeParams{Op: api.OpAptInstall, Params: params}, &described); err != nil {
		t.Fatal(err)
	}
	res := described.Resource
	if res.Kind == "" {
		t.Fatalf("describe %+v", described)
	}
	// only the control service's link may describe or act
	if err := w.AsWith("bob", acting(api.Grant{}), api.OpStateTarget, api.DescribeParams{Op: api.OpAptInstall, Params: params}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("bob describes: %v", err)
	}
	full := api.Grant{Rule: "builtin/admin", Detail: "admin", Scope: api.ScopeFull}
	if err := w.AsWith("bob", acting(full), api.OpAptInstall, create, nil); Code(err) != api.CodeDenied {
		t.Fatalf("bob acts: %v", err)
	}
	// a grant needs a scope
	if err := w.AsWith(ctl, acting(api.Grant{Rule: "x", Scope: "all"}), api.OpAptInstall, create, nil); Code(err) != api.CodeInvalid {
		t.Fatalf("bad scope: %v", err)
	}
	if err := w.AsWith(ctl, acting(full), api.OpAptInstall, create, nil); err != nil {
		t.Fatal(err)
	}
	// the audit record names the account and the control service's rule
	list := w.ExecAudit("root", api.AuditQuery{Limit: 20})
	found := false
	for _, e := range list {
		if e.Op == string(api.OpAptInstall) && e.Account == "alice" && e.Delegate == "control-service" && e.Rule == "builtin/admin" && e.Outcome == "ok" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no audit record of the forwarded apt.install: %+v", list)
	}
}
