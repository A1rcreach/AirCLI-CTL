package wiring

import (
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
)

func TestControlContractsAreCompleteAndAcyclic(t *testing.T) {
	if err := module.ValidateContracts(nil, controlContracts()); err != nil {
		t.Fatal(err)
	}
}

func TestAssemblePartsRejectsCyclesAndUndeclaredNeeds(t *testing.T) {
	_, err := orderParts([]part{
		{contract: module.Contract{Name: "a", Provides: []string{"cap.a"}, Requires: []string{"cap.b"}}},
		{contract: module.Contract{Name: "b", Provides: []string{"cap.b"}, Requires: []string{"cap.a"}}},
	})
	if err == nil || !strings.Contains(err.Error(), "dependency cycle") {
		t.Fatalf("expected dependency cycle error, got %v", err)
	}

	_, err = assembleParts([]part{
		{
			contract: module.Contract{Name: "provider", Provides: []string{"cap.p"}},
			build:    func(_ *registry) any { return "ok" },
		},
		{
			contract: module.Contract{Name: "consumer", Provides: []string{"cap.c"}},
			build: func(r *registry) any {
				return need[string](r, "cap.p")
			},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "does not declare it") {
		t.Fatalf("expected undeclared dependency error, got %v", err)
	}
}
