package world

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// The authorization audit is queried through audit.authz.*: every
// request leaves an intent and a result, a denial only an intent; only
// administrators read it, and the chain verifies.
func TestAuthorizationAuditQuery(t *testing.T) {
	w := New(t)
	var whoami api.WhoamiResult
	w.Must("bob", api.OpIdentityWhoami, api.Empty{}, &whoami)
	if c := Code(w.As("bob", api.OpAuditAuthzList, api.AuditAuthzListParams{Limit: 10}, nil)); c != api.CodeDenied {
		t.Fatalf("bob reads the authorization audit: %s", c)
	}
	var recs []api.DecisionRecord
	w.Must("alice", api.OpAuditAuthzList, api.AuditAuthzListParams{Limit: 1000}, &recs)
	var intent, result, denied bool
	for _, r := range recs {
		switch {
		case r.Op == "identity.whoami" && r.User == "bob" && r.Phase == "intent" && r.Decision == "allow":
			intent = true
		case r.Op == "identity.whoami" && r.User == "bob" && r.Phase == "result" && r.Outcome == "ok":
			result = true
		case r.Op == "audit.authz.list" && r.User == "bob" && r.Decision == "deny":
			denied = true
		}
	}
	if !intent || !result || !denied {
		t.Fatalf("intent %v result %v denial %v in %d records", intent, result, denied, len(recs))
	}
	for i := 1; i < len(recs); i++ {
		if recs[i].Seq != recs[i-1].Seq+1 {
			t.Fatalf("records not oldest first: %d after %d", recs[i].Seq, recs[i-1].Seq)
		}
	}
	var v api.AuditVerifyResult
	w.Must("alice", api.OpAuditAuthzVerify, api.Empty{}, &v)
	if !v.OK || v.Records == 0 {
		t.Fatalf("verify: %+v", v)
	}
	var few []api.DecisionRecord
	w.Must("alice", api.OpAuditAuthzList, api.AuditAuthzListParams{Limit: 2}, &few)
	if len(few) != 2 || few[1].Seq < recs[len(recs)-1].Seq {
		t.Fatalf("limit 2 is not the newest two: %+v", few)
	}
}
