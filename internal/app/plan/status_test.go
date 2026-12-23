package plan_test

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/plan"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

func TestStatusMapsOperation(t *testing.T) {
	t.Parallel()
	st := plan.Status(port.Operation{Key: "k1", ID: "op-1", State: "committed", Error: "boom"})
	if st.Key != "k1" || st.OpID != "op-1" || st.State != "committed" || st.Error != "boom" {
		t.Fatalf("%+v", st)
	}
	empty := plan.Status(port.Operation{})
	if empty.Key != "" || empty.OpID != "" || empty.State != "" || empty.Error != "" {
		t.Fatalf("%+v", empty)
	}
}
