package wiring

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
)

func TestControlContractsAreCompleteAndAcyclic(t *testing.T) {
	if err := module.ValidateContracts(nil, controlContracts()); err != nil {
		t.Fatal(err)
	}
}
