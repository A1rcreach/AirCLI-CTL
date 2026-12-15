//go:build harness

package acceptance

import (
	"slices"
	"strconv"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// oldestFirst turns a page of an audit layer (newest first) into time
// order.
func oldestFirst[T any](rs []T) []T {
	slices.Reverse(rs)
	return rs
}

// authzRecords is the newest n records of the authorization audit as
// user reads them with the CLI, oldest first.
func authzRecords(t *testing.T, user string, n int) []api.DecisionRecord {
	t.Helper()
	return oldestFirst(decode[api.AuditAuthzListResult](t, ok(t, user, "audit", "authz", "list", "-n", strconv.Itoa(n))).Records)
}

// execRecords is the newest n records of the execution audit as user
// reads them with the CLI, oldest first.
func execRecords(t *testing.T, user string, n int) []api.AuditRecord {
	t.Helper()
	return oldestFirst(decode[api.AuditExecListResult](t, ok(t, user, "audit", "exec", "list", "-n", strconv.Itoa(n))).Records)
}
