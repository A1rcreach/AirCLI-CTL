package world

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/identity"
)

// ctlLink restarts w with a CTL service account as the delegate.
func ctlLink(w *World) string {
	u := w.Accounts.AddUser("airctl-ctl")
	w.Opts.Delegation = identity.Delegation{User: u.Name, UID: u.UID, TTL: time.Hour}
	w.Restart()
	return u.Name
}

// TestForwardedGrant: the CTL service describes the target, decides, and
// forwards the request with its grant; the daemon only checks the link
// and the revision the CTL service authorized.
func TestForwardedGrant(t *testing.T) {
	w := New(t)
	if err := create(w, "alice", "web", nil); err != nil {
		t.Fatal(err)
	}
	ctl := ctlLink(w)
	alice, _ := w.Accounts.User("alice")
	acting := func(g api.Grant) apiclient.Envelope {
		return apiclient.Envelope{Acting: &api.Acting{User: "alice", UID: alice.UID, Host: "alice", Via: "cli", Grant: g}}
	}
	params, _ := json.Marshal(api.NameParams{Name: "web"})
	var res api.Resource
	if err := w.AsWith(ctl, acting(api.Grant{}), api.OpAccessDescribe, api.DescribeParams{Op: api.OpServiceDelete, Params: params}, &res); err != nil {
		t.Fatal(err)
	}
	if res.Kind != "service" || res.Service == nil || res.Service.Name != "web" || res.Revision == 0 {
		t.Fatalf("describe %+v", res)
	}
	// only the CTL service's link may describe or act
	if err := w.AsWith("bob", acting(api.Grant{}), api.OpAccessDescribe, api.DescribeParams{Op: api.OpServiceDelete, Params: params}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("bob describes: %v", err)
	}
	full := api.Grant{Rule: "builtin:admin", Reason: "admin", Scope: api.ScopeFull, Revision: res.Revision}
	if err := w.AsWith("bob", acting(full), api.OpServiceDelete, api.NameParams{Name: "web"}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("bob acts: %v", err)
	}
	// a grant needs a scope; a stale revision is a conflict
	if err := w.AsWith(ctl, acting(api.Grant{Rule: "x", Scope: "all"}), api.OpServiceDelete, api.NameParams{Name: "web"}, nil); Code(err) != api.CodeInvalid {
		t.Fatalf("bad scope: %v", err)
	}
	stale := full
	stale.Revision = res.Revision + 7
	if err := w.AsWith(ctl, acting(stale), api.OpServiceDelete, api.NameParams{Name: "web"}, nil); Code(err) != api.CodeConflict {
		t.Fatalf("stale revision: %v", err)
	}
	if err := w.AsWith(ctl, acting(full), api.OpServiceDelete, api.NameParams{Name: "web"}, nil); err != nil {
		t.Fatal(err)
	}
	// the audit record names the account and the CTL service's rule
	var list []api.AuditRecord
	w.Must("root", api.OpAuditList, api.AuditListParams{Limit: 5}, &list)
	found := false
	for _, e := range list {
		if e.Op == string(api.OpServiceDelete) && e.User == "alice" && strings.HasPrefix(e.Rule, "ctl:") && e.Outcome == "ok" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no audit record of the forwarded delete: %+v", list)
	}
}
