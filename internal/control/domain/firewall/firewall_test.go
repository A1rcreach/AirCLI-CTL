package firewall

import (
	"errors"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func TestFirewallSafetyFloor(t *testing.T) {
	floor := FloorConfig{SSHPort: 2222, HubPort: 7443}
	okRules := []Rule{{Proto: "tcp", Port: 443, Action: "accept"}}
	if err := ValidateRules(okRules, floor); err != nil {
		t.Fatalf("valid rule rejected: %v", err)
	}
	for _, bad := range [][]Rule{
		{{Proto: "tcp", Port: 2222, Action: "drop"}},
		{{Proto: "tcp", Port: 7443, Action: "drop"}},
		{{Proto: "tcp", Port: 80, SourceCIDR: "127.0.0.0/8", Action: "drop"}},
	} {
		if err := ValidateRules(bad, floor); !errors.Is(err, fault.SafetyCheck) {
			t.Errorf("rule %+v: got %v, want SafetyCheck", bad, err)
		}
	}
}
