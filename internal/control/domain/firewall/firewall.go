// Package firewall defines the allowlist-based nftables policy domain with
// mandatory host anti-lockout safety floors and 60-second confirmation rollback.
package firewall

import (
	"net/netip"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// ConfirmWindowSeconds is how long a new firewall policy stays in
// pending_confirm before the host agent automatically rolls back.
const ConfirmWindowSeconds = 60

// Rule is one allowlist firewall rule.
type Rule struct {
	Proto      string `json:"proto"`       // "tcp" | "udp"
	Port       int    `json:"port"`        // 1..65535
	SourceCIDR string `json:"source_cidr"` // optional, e.g. "10.0.0.0/8"
	Action     string `json:"action"`      // "accept" | "drop"
}

// FloorConfig names the host's protected ports that cannot be dropped.
type FloorConfig struct {
	SSHPort int
	HubPort int
}

// ValidateRules verifies every rule against syntax and anti-lockout safety floors.
func ValidateRules(rules []Rule, floor FloorConfig) error {
	sshPort := floor.SSHPort
	if sshPort == 0 {
		sshPort = 22
	}
	for _, r := range rules {
		if r.Proto != "tcp" && r.Proto != "udp" {
			return fault.New(fault.Invalid, "firewall proto must be tcp or udp")
		}
		if r.Port < 1 || r.Port > 65535 {
			return fault.New(fault.Invalid, "firewall port %d out of range", r.Port)
		}
		if r.Action != "accept" && r.Action != "drop" {
			return fault.New(fault.Invalid, "firewall action must be accept or drop")
		}
		if r.SourceCIDR != "" {
			pfx, err := netip.ParsePrefix(r.SourceCIDR)
			if err != nil {
				return fault.New(fault.Invalid, "invalid source_cidr %q: %v", r.SourceCIDR, err)
			}
			if r.Action == "drop" && pfx.Addr().IsLoopback() {
				return fault.New(fault.SafetyCheck, "cannot drop loopback traffic (%s)", r.SourceCIDR)
			}
		}
		if r.Action == "drop" && r.Proto == "tcp" {
			if r.Port == sshPort {
				return fault.New(fault.SafetyCheck, "cannot drop SSH port %d", sshPort)
			}
			if floor.HubPort > 0 && r.Port == floor.HubPort {
				return fault.New(fault.SafetyCheck, "cannot drop Hub tunnel port %d", floor.HubPort)
			}
		}
		if strings.ContainsAny(r.SourceCIDR, ";|\n\r{}") {
			return fault.New(fault.Invalid, "unsafe characters in source_cidr")
		}
	}
	return nil
}
