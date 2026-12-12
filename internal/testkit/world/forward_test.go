package world

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
)

// TestForwardedGrant: the CTL service describes the target, decides, and
// forwards the request with its grant; the daemon only checks the link
// and the revision the CTL service authorized.
func TestForwardedGrant(t *testing.T) {
	w := New(t)
	ctl := w.ctl.Name
	alice, _ := w.Accounts.User("alice")
	acting := func(g api.Grant) apiclient.Envelope {
		return apiclient.Envelope{Acting: &api.Acting{User: "alice", UID: alice.UID, Host: "alice", Via: "cli", Grant: g}}
	}
	create := api.SSHKeyGenerateParams{User: "bob", Name: "fwd"}
	params, _ := json.Marshal(create)
	var described api.Described
	if err := w.AsWith(ctl, acting(api.Grant{}), api.OpAccessDescribe, api.DescribeParams{Op: api.OpSSHKeyGenerate, Params: params}, &described); err != nil {
		t.Fatal(err)
	}
	res := described.Resource
	if res.Kind == "" || res.Name != "bob" {
		t.Fatalf("describe %+v", described)
	}
	// only the CTL service's link may describe or act
	if err := w.AsWith("bob", acting(api.Grant{}), api.OpAccessDescribe, api.DescribeParams{Op: api.OpSSHKeyGenerate, Params: params}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("bob describes: %v", err)
	}
	full := api.Grant{Rule: "builtin:admin", Reason: "admin", Scope: api.ScopeFull}
	if err := w.AsWith("bob", acting(full), api.OpSSHKeyGenerate, create, nil); Code(err) != api.CodeDenied {
		t.Fatalf("bob acts: %v", err)
	}
	// a grant needs a scope
	if err := w.AsWith(ctl, acting(api.Grant{Rule: "x", Scope: "all"}), api.OpSSHKeyGenerate, create, nil); Code(err) != api.CodeInvalid {
		t.Fatalf("bad scope: %v", err)
	}
	if err := w.AsWith(ctl, acting(full), api.OpSSHKeyGenerate, create, nil); err != nil {
		t.Fatal(err)
	}
	// the audit record names the account and the CTL service's rule
	var list []api.AuditRecord
	w.Must("root", api.OpAuditExecList, api.AuditExecListParams{Limit: 5}, &list)
	found := false
	for _, e := range list {
		if e.Op == string(api.OpSSHKeyGenerate) && e.User == "alice" && strings.HasPrefix(e.Rule, "ctl:") && e.Outcome == "ok" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no audit record of the forwarded generate: %+v", list)
	}
}
