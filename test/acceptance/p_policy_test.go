//go:build harness

package acceptance

import (
	"slices"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// The single policy entry on the real system: the fixture's roles and
// versions, the ops account's rule (test role deployer), editing and
// rolling back, explain, and the audit rule.
func TestP_PolicyRoles(t *testing.T) {
	pol := decode[api.AccessResult](t, ok(t, "adm1", "access", "show"))
	versions := map[string]int64{}
	for _, r := range pol.Roles {
		versions[r.Name] = r.Version
	}
	if versions["admin"] != 0 || versions["member"] != 1 || versions[deployerRole] != 1 || versions["alice"] != 1 {
		t.Fatalf("fixture policy: %+v", pol)
	}
	dep := decode[api.AccessRoleResult](t, ok(t, "adm1", "access", "role", "show", deployerRole))
	if dep.Current == nil || len(dep.Current.Rules) != 1 || !slices.Equal(dep.Current.Rules[0].Selector.Attrs["plain"], []string{"true"}) {
		t.Fatalf("deployer: %+v", dep)
	}

	ok(t, "alice", "service", "create", "pg1", "--exec", "/usr/bin/sleep", "--exec", "infinity", "--yes")
	ok(t, "alice", "service", "install", "pg1", "--yes")
	// bob holds member only; ops holds the deployer start/stop/restart/backup rule
	ok(t, "bob", "service", "status", "pg1")
	deny(t, api.CodeDenied, "bob", "service", "stop", "pg1", "--yes")
	deny(t, api.CodeDenied, "bob", "service", "create", "pg2", "--exec", "/usr/bin/true", "--yes")
	ok(t, "ops", "service", "stop", "pg1", "--yes")
	ok(t, "ops", "service", "start", "pg1", "--yes")
	deny(t, api.CodeDenied, "ops", "service", "uninstall", "pg1", "--yes")

	ex := decode[api.AccessExplainResult](t, ok(t, "adm1", "access", "explain", "--account", "ops", "service.stop", "pg1"))
	if !ex.Decision.Allow || ex.Decision.Rule != "role/"+deployerRole+"@1" || len(ex.Trace) == 0 {
		t.Fatalf("explain: %+v", ex)
	}
	deny(t, api.CodeDenied, "bob", "access", "explain", "--account", "ops", "service.stop", "pg1")
	if ex := decode[api.AccessExplainResult](t, ok(t, "bob", "access", "explain", "service.stop", "pg1")); ex.Decision.Allow {
		t.Fatalf("bob explain: %+v", ex)
	}
	// an edit takes effect on the next request; a stale one is refused;
	// a rollback publishes the earlier rules again
	ok(t, "adm1", "access", "role", "create", "bobrole", "--rules", rulesFile("bobrole", "[{\"ops\":[\"service.restart\"],\"selector\":{\"names\":[\"pg1\"]}}]"), "--yes")
	ok(t, "adm1", "identity", "account", "role", "add", "bob", "bobrole", "--yes")
	ok(t, "bob", "service", "restart", "pg1", "--yes")
	empty := rulesFile("empty", "[]")
	ok(t, "adm1", "access", "role", "edit", "bobrole", "--expect-version", "1", "--rules", empty, "--yes")
	deny(t, api.CodeDenied, "bob", "service", "restart", "pg1", "--yes")
	deny(t, api.CodeConflict, "adm1", "access", "role", "edit", "bobrole", "--expect-version", "1", "--rules", empty, "--yes")
	deny(t, api.CodeInvalid, "adm1", "access", "role", "edit", "bobrole", "--expect-version", "2", "--rules", rulesFile("bad", "[{\"ops\":[\"host_user.create\"]}]"), "--yes")
	deny(t, api.CodeInvalid, "adm1", "access", "role", "edit", "bobrole", "--expect-version", "2", "--rules", rulesFile("sel", "[{\"effect\":\"allow\",\"ops\":[\"service.list\"],\"selector\":{\"attrs\":{\"plain\":[\"true\"]}}}]"), "--yes")
	ok(t, "adm1", "access", "role", "rollback", "bobrole", "--to", "1", "--expect-version", "2", "--yes")
	ok(t, "bob", "service", "restart", "pg1", "--yes")
	if h := decode[api.AccessRoleHistoryResult](t, ok(t, "adm1", "access", "role", "history", "bobrole")); len(h.Versions) != 3 || h.Versions[2].Source != "rollback" || h.Versions[2].Digest != h.Versions[0].Digest {
		t.Fatalf("history: %+v", h)
	}
	// a role still assigned is not deleted; taken away, it is
	deny(t, api.CodeConflict, "adm1", "access", "role", "delete", "bobrole", "--yes")
	ok(t, "adm1", "identity", "account", "role", "remove", "bob", "bobrole", "--yes")
	ok(t, "adm1", "access", "role", "delete", "bobrole", "--yes")
	if who := decode[api.WhoamiResult](t, ok(t, "bob", "identity", "whoami")); !slices.Equal(who.Roles, []string{"member"}) {
		t.Fatalf("roles after removal: %+v", who)
	}

	// the role rule is the control service's decision, audited in its chain
	if !ctlAuditHas(t, "ops", "service.stop", "allow", "role/"+deployerRole+"@1", "pg1") {
		t.Fatal("no audit record naming the role rule")
	}
	ok(t, "alice", "service", "uninstall", "pg1", "--yes")
	ok(t, "alice", "service", "delete", "pg1", "--yes")
}
