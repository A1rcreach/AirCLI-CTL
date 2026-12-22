package archtest

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// TestNodeLocalOpsNoOwnerRelation enforces the architectural invariant that
// NodeLocal operations never declare OwnerRelation: true. DescribeLocal runs
// on a Spoke with an empty Caller{} (Spokes do not hold Hub account identity
// or authorize), so ownership-based authorization cannot be combined with
// NodeLocal execution.
func TestNodeLocalOpsNoOwnerRelation(t *testing.T) {
	metas := opMetas(t)
	checked := 0
	for name, m := range metas {
		op := api.Op(name)
		if !op.NodeLocal() {
			continue
		}
		checked++
		if m.AllowsRelation("owner") {
			t.Errorf("NodeLocal op %s must not declare OwnerRelation: true (DescribeLocal runs with empty Caller{})", op)
		}
	}
	if checked == 0 {
		t.Fatal("expected at least one NodeLocal op to be checked")
	}
}
