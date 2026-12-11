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
	var opsGrant, aliceGrant *api.GroupGrant
	for i, g := range pol.Grants {
		switch g.Group {
		case "ops":
			opsGrant = &pol.Grants[i]
		case "alice":
			aliceGrant = &pol.Grants[i]
		}
	}
	if opsGrant == nil || aliceGrant == nil || !opsGrant.Selector.PlainOnly || len(pol.AdminGroups) != 1 || pol.AdminGroups[0] != "sudo" {
		t.Fatalf("seeded policy: %+v", pol)
	}

	ok(t, "alice", "service", "create", "pg1", "--kind", "server", "--exec-start", "/usr/bin/sleep", "--exec-start", "infinity", "--yes")
	ok(t, "alice", "service", "install", "pg1", "--yes")
	// bob has no grant; ops holds the seeded start/stop/restart/backup grant
	deny(t, api.CodeDenied, "bob", "service", "stop", "pg1", "--yes")
	deny(t, api.CodeDenied, "bob", "service", "create", "pg2", "--kind", "server", "--exec-start", "/usr/bin/true", "--yes")
	ok(t, "ops", "service", "stop", "pg1", "--yes")
	ok(t, "ops", "service", "start", "pg1", "--yes")
	deny(t, api.CodeDenied, "ops", "service", "uninstall", "pg1", "--yes")

	ex := decode[api.PolicyExplainResult](t, ok(t, "adm1", "policy", "explain", "--as", "ops", "service.stop", "pg1"))
	if !ex.Decision.Allow || ex.Decision.Rule != "grant:"+itoa(opsGrant.ID) || len(ex.Trace) == 0 {
		t.Fatalf("explain: %+v", ex)
	}
	deny(t, api.CodeDenied, "bob", "policy", "explain", "--as", "ops", "service.stop", "pg1")
	if ex := decode[api.PolicyExplainResult](t, ok(t, "bob", "policy", "explain", "service.stop", "pg1")); ex.Decision.Allow {
		t.Fatalf("bob explain: %+v", ex)
	}
	// clients can never issue the reconciler's internal operation
	if r := raw(t, "root", `{"id":"1","op":"reconcile.correct","params":{"name":"pg1","actions":["start"]}}`); r.OK || r.Error.Code != api.CodeDenied {
		t.Fatalf("root reconcile.correct: %+v", r)
	}
	// revoke takes effect on the next request
	g := decode[api.PolicyGrantResult](t, ok(t, "adm1", "policy", "grant", "bob", "--ops", "service.restart", "--services", "pg1", "--yes"))
	ok(t, "bob", "service", "restart", "pg1", "--yes")
	ok(t, "adm1", "policy", "revoke", itoa(g.ID), "--yes")
	deny(t, api.CodeDenied, "bob", "service", "restart", "pg1", "--yes")
	deny(t, api.CodeInvalid, "adm1", "policy", "grant", "bob", "--ops", "user.create", "--yes")

	found := false
	for _, a := range decode[[]api.AuditRecord](t, ok(t, "adm1", "audit", "list", "-n", "50")) {
		if a.User == "ops" && a.Op == "service.stop" && a.Rule == "grant:"+itoa(opsGrant.ID) && strings.Contains(a.Reason, "pg1") {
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
