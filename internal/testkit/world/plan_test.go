package world

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// plan.query: the idempotency lookup of the link protocol. A key no plan
// used is not found, a malformed key is refused, and only an admin
// caller (today root or an admin; the CTL service's link once link
// admission lands) may ask.
func TestPlanQuery(t *testing.T) {
	w := New(t)
	var st api.PlanStatus
	if err := w.As("alice", api.OpPlanQuery, api.PlanQueryParams{Key: "ctl:never-sent-1"}, &st); Code(err) != api.CodeNotFound {
		t.Fatalf("unknown key: %v", err)
	}
	if err := w.As("root", api.OpPlanQuery, api.PlanQueryParams{Key: "bad key"}, &st); Code(err) != api.CodeInvalid {
		t.Fatalf("bad key: %v", err)
	}
	if err := w.As("bob", api.OpPlanQuery, api.PlanQueryParams{Key: "ctl:never-sent-1"}, &st); Code(err) != api.CodeDenied {
		t.Fatalf("a member asked: %v", err)
	}
}
