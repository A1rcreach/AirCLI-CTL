package e2e_test

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// The authorization audit is queried through audit.authz.*: every
// request leaves an intent and a result, a denial only an intent; only
// administrators read it, and the chain verifies.
func TestAuthorizationAuditQuery(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	var whoami api.WhoamiResult
	w.Must("bob", api.OpIdentityWhoami, api.Empty{}, &whoami)
	if c := world.Code(w.As("bob", api.OpAuditAuthzList, api.AuditQuery{Limit: 10}, nil)); c != api.CodeDenied {
		t.Fatalf("bob reads the authorization audit: %s", c)
	}
	recs := w.AuthzAudit("alice", api.AuditQuery{Limit: 500})
	var intent, result, denied bool
	for _, r := range recs {
		switch {
		case r.Op == "identity.whoami" && r.Account == "bob" && r.Phase == "intent" && r.Decision == "allow":
			intent = true
		case r.Op == "identity.whoami" && r.Account == "bob" && r.Phase == "result" && r.Outcome == "ok":
			result = true
		case r.Op == "audit.authz.list" && r.Account == "bob" && r.Decision == "deny":
			denied = true
		}
	}
	if !intent || !result || !denied {
		t.Fatalf("intent %v result %v denial %v in %d records", intent, result, denied, len(recs))
	}
	for i := 1; i < len(recs); i++ {
		if recs[i].Seq != recs[i-1].Seq-1 {
			t.Fatalf("records not newest first: %d after %d", recs[i].Seq, recs[i-1].Seq)
		}
	}
	var v api.AuditVerifyResult
	w.Must("alice", api.OpAuditAuthzVerify, api.Empty{}, &v)
	if !v.OK || v.Records == 0 {
		t.Fatalf("verify: %+v", v)
	}
	few := w.AuthzAudit("alice", api.AuditQuery{Limit: 2})
	if len(few) != 2 || few[0].Seq <= few[1].Seq || few[1].Seq < recs[0].Seq {
		t.Fatalf("limit 2 is not the newest two: %+v", few)
	}
}
