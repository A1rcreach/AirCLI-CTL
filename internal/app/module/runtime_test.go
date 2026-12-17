package module

import (
	"slices"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// The SPI keeps its own runtime type; its kinds are exactly the runtime
// table's, in its order.
func TestSPIRuntimesFollowTheTable(t *testing.T) {
	var got []string
	for _, k := range spi.RuntimeKinds {
		got = append(got, string(k))
	}
	if !slices.Equal(got, runtimes.Kinds()) {
		t.Fatalf("spi.RuntimeKinds %v, runtimes.Kinds %v", got, runtimes.Kinds())
	}
}
