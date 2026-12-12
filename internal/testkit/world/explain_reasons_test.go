package world

import (
	"slices"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	ctlaudit "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
)

// TestAuditRecordsRoleVersions: an intent records the reason as a fixed
// word, the role versions the caller held and the authorization
// revision; policy.explain answers the same three.
func TestAuditRecordsRoleVersions(t *testing.T) {
	w := New(t)
	w.Permit("bob", "service.restart")
	rev := revision(t, w)
	held := []string{"role:bob@1", "role:user@1"}
	w.Must("bob", api.OpUserList, api.UserListParams{}, nil)
	_ = w.As("bob", api.OpPolicyShow, api.Empty{}, nil)
	var got []ctlaudit.Record
	for _, r := range w.CTLAudit() {
		if r.Phase == ctlaudit.Intent && r.User == "bob" {
			got = append(got, r)
		}
	}
	if len(got) != 2 {
		t.Fatalf("intents %+v", got)
	}
	for i, want := range []string{"role", "class-admin-only"} {
		r := got[i]
		slices.Sort(r.Roles)
		if r.ReasonCode != want || !slices.Equal(r.Roles, held) || r.AuthzRevision != rev {
			t.Errorf("intent %s: reason %q roles %v revision %d (want %d)", r.Op, r.ReasonCode, r.Roles, r.AuthzRevision, rev)
		}
	}
	var ex api.PolicyExplainResult
	w.Must("alice", api.OpPolicyExplain, api.PolicyExplainParams{Subject: "bob", Op: "policy.show"}, &ex)
	slices.Sort(ex.Decision.Roles)
	if ex.Decision.ReasonCode != "class-admin-only" || !slices.Equal(ex.Decision.Roles, held) || ex.Decision.AuthzRevision != rev {
		t.Fatalf("explain %+v", ex.Decision)
	}
}
