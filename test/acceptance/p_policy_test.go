//go:build harness

package acceptance

import (
	"strconv"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// The single policy entry on the real system: grants, the seeded ops
// grant, explain, and the audit rule.
func TestP_PolicyGrants(t *testing.T) {
	pol := decode[api.PolicyResult](t, ok(t, "adm1", "policy", "show"))
	var opsGrant, aliceGrant *api.Permission
	for i, g := range pol.Permissions {
		switch g.Role {
		case "operator":
			opsGrant = &pol.Permissions[i]
		case "alice":
			aliceGrant = &pol.Permissions[i]
		}
	}
	if opsGrant == nil || aliceGrant == nil || !opsGrant.Selector.PlainOnly {
		t.Fatalf("seeded policy: %+v", pol)
	}

	ok(t, "alice", "service", "create", "pg1", "--kind", "server", "--exec", "/usr/bin/sleep", "--exec", "infinity", "--yes")
	ok(t, "alice", "service", "install", "pg1", "--yes")
	// bob has no grant; ops holds the seeded start/stop/restart/backup grant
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
	// clients can never issue the reconciler's internal operation
	if r := raw(t, "root", `{"id":"1","op":"reconcile.correct","params":{"name":"pg1","actions":["start"]}}`); r.OK || r.Error.Code != api.CodeDenied {
		t.Fatalf("root reconcile.correct: %+v", r)
	}
	// revoke takes effect on the next request
	ok(t, "adm1", "policy", "role", "create", "bobrole", "--yes")
	ok(t, "adm1", "identity", "account", "set-role", "bob", "bobrole", "--yes")
	g := decode[api.PolicyGrantResult](t, ok(t, "adm1", "policy", "grant", "bobrole", "--ops", "service.restart", "--services", "pg1", "--yes"))
	ok(t, "bob", "service", "restart", "pg1", "--yes")
	ok(t, "adm1", "policy", "revoke", itoa(g.ID), "--yes")
	deny(t, api.CodeDenied, "bob", "service", "restart", "pg1", "--yes")
	deny(t, api.CodeInvalid, "adm1", "policy", "grant", "bobrole", "--ops", "user.create", "--yes")
	ok(t, "adm1", "policy", "role", "delete", "bobrole", "--yes")
	if who := decode[api.WhoamiResult](t, ok(t, "bob", "identity", "whoami")); who.Role != "member" {
		t.Fatalf("holder of a deleted role: %+v", who)
	}

	found := false
	for _, a := range decode[[]api.AuditRecord](t, ok(t, "adm1", "audit", "list", "-n", "50")) {
		if a.User == "ops" && a.Op == "service.stop" && a.Rule == "permission:"+itoa(opsGrant.ID) && strings.Contains(a.Reason, "pg1") {
			found = true
		}
	}
	if !found {
		t.Fatal("no audit record naming the grant rule")
	}
	ok(t, "alice", "service", "uninstall", "pg1", "--yes")
	ok(t, "alice", "service", "delete", "pg1", "--yes")
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
