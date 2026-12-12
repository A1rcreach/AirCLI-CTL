//go:build harness

package acceptance

import (
	"slices"
	"strconv"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// The single policy entry on the real system: grants, the ops account's
// grant (test role deployer), explain, and the audit rule.
func TestP_PolicyGrants(t *testing.T) {
	pol := decode[api.PolicyResult](t, ok(t, "adm1", "policy", "show"))
	var opsGrant, aliceGrant *api.Permission
	for i, g := range pol.Permissions {
		switch g.Role {
		case deployerRole:
			opsGrant = &pol.Permissions[i]
		case "alice":
			aliceGrant = &pol.Permissions[i]
		}
	}
	if opsGrant == nil || aliceGrant == nil || !opsGrant.Selector.PlainOnly {
		t.Fatalf("fixture policy: %+v", pol)
	}

	ok(t, "alice", "service", "create", "pg1", "--kind", "server", "--exec", "/usr/bin/sleep", "--exec", "infinity", "--yes")
	ok(t, "alice", "service", "install", "pg1", "--yes")
	// bob has no grant; ops holds the deployer start/stop/restart/backup grant
	deny(t, api.CodeDenied, "bob", "service", "stop", "pg1", "--yes")
	deny(t, api.CodeDenied, "bob", "service", "create", "pg2", "--kind", "server", "--exec", "/usr/bin/true", "--yes")
	ok(t, "ops", "service", "stop", "pg1", "--yes")
	ok(t, "ops", "service", "start", "pg1", "--yes")
	deny(t, api.CodeDenied, "ops", "service", "uninstall", "pg1", "--yes")

	ex := decode[api.PolicyExplainResult](t, ok(t, "adm1", "policy", "explain", "--subject", "ops", "service.stop", "pg1"))
	if !ex.Decision.Allow || ex.Decision.Rule != "permission:"+itoa(opsGrant.ID) || len(ex.Trace) == 0 {
		t.Fatalf("explain: %+v", ex)
	}
	deny(t, api.CodeDenied, "bob", "policy", "explain", "--subject", "ops", "service.stop", "pg1")
	if ex := decode[api.PolicyExplainResult](t, ok(t, "bob", "policy", "explain", "service.stop", "pg1")); ex.Decision.Allow {
		t.Fatalf("bob explain: %+v", ex)
	}
	// revoke takes effect on the next request
	ok(t, "adm1", "policy", "role", "create", "bobrole", "--yes")
	ok(t, "adm1", "identity", "account", "role", "add", "bob", "bobrole", "--yes")
	g := decode[api.PolicyGrantResult](t, ok(t, "adm1", "policy", "grant", "bobrole", "--ops", "service.restart", "--services", "pg1", "--yes"))
	ok(t, "bob", "service", "restart", "pg1", "--yes")
	ok(t, "adm1", "policy", "revoke", itoa(g.ID), "--yes")
	deny(t, api.CodeDenied, "bob", "service", "restart", "pg1", "--yes")
	deny(t, api.CodeInvalid, "adm1", "policy", "grant", "bobrole", "--ops", "user.create", "--yes")
	// a role still assigned is not deleted; taken away, it is
	deny(t, api.CodeConflict, "adm1", "policy", "role", "delete", "bobrole", "--yes")
	ok(t, "adm1", "identity", "account", "role", "remove", "bob", "bobrole", "--yes")
	ok(t, "adm1", "policy", "role", "delete", "bobrole", "--yes")
	if who := decode[api.WhoamiResult](t, ok(t, "bob", "identity", "whoami")); !slices.Equal(who.Roles, []string{"member"}) {
		t.Fatalf("roles after removal: %+v", who)
	}

	// the grant rule is the CTL service's decision, audited in its chain
	found := ctlAuditHas(t, "ops", "service.stop", "allow", "permission:"+itoa(opsGrant.ID), "pg1")
	if !found {
		t.Fatal("no audit record naming the grant rule")
	}
	ok(t, "alice", "service", "uninstall", "pg1", "--yes")
	ok(t, "alice", "service", "delete", "pg1", "--yes")
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
