package e2e_test

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"slices"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	ctlaudit "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
)

// TestAuditRecordsRoleVersions: an intent records the reason as a fixed
// word, the role versions the caller held and the authorization
// revision; access.explain answers the same three.
func TestAuditRecordsRoleVersions(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Permit("bob", "service.restart")
	rev := revision(t, w)
	held := []string{"role/bob@1", "role/member@1"}
	w.Must("bob", api.OpHostUserList, api.UserListParams{}, nil)
	_ = w.As("bob", api.OpAccessShow, api.Empty{}, nil)
	var got []ctlaudit.Record
	for _, r := range w.CTLAudit() {
		if r.Phase == ctlaudit.Intent && r.Account == "bob" {
			got = append(got, r)
		}
	}
	if len(got) != 2 {
		t.Fatalf("intents %+v", got)
	}
	for i, want := range []string{"role", "no-rule"} {
		r := got[i]
		slices.Sort(r.Roles)
		if r.ReasonCode != want || !slices.Equal(r.Roles, held) || r.AuthzRevision != rev {
			t.Errorf("intent %s: reason %q roles %v revision %d (want %d)", r.Op, r.ReasonCode, r.Roles, r.AuthzRevision, rev)
		}
	}
	var ex api.AccessExplainResult
	w.Must("alice", api.OpAccessExplain, api.AccessExplainParams{Account: "bob", Op: "access.show"}, &ex)
	slices.Sort(ex.Decision.Roles)
	if ex.Decision.ReasonCode != "no-rule" || !slices.Equal(ex.Decision.Roles, held) || ex.Decision.AuthzRevision != rev {
		t.Fatalf("explain %+v", ex.Decision)
	}
}
