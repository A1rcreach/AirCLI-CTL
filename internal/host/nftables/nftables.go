// Package nftables renders and atomically applies allowlist-based nftables
// policies with anti-lockout safety floors and a 60-second local auto-rollback
// timer if the caller does not confirm connectivity.
package nftables

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/execx"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/genguard"
)

const DefaultConfirmWindow = 60 * time.Second

// Rule is one allowlist firewall rule.
type Rule struct {
	Proto      string `json:"proto"`
	Port       int    `json:"port"`
	SourceCIDR string `json:"source_cidr"`
	Action     string `json:"action"`
}

// FloorConfig names protected ports that cannot be dropped.
type FloorConfig struct {
	SSHPort int
	HubPort int
}

// ValidateRules verifies syntax and anti-lockout safety floors.
func ValidateRules(rules []Rule, floor FloorConfig) error {
	sshPort := floor.SSHPort
	if sshPort == 0 {
		sshPort = 22
	}
	for _, r := range rules {
		if r.Proto != "tcp" && r.Proto != "udp" {
			return fault.User(fault.Invalid, "err.detail.gateway.firewall_proto_tcp_udp", nil, "firewall proto must be tcp or udp")
		}
		if r.Port < 1 || r.Port > 65535 {
			return fault.User(fault.Invalid, "err.detail.gateway.firewall_port_out_of_range", map[string]string{"port": fmt.Sprint(r.Port)}, "firewall port %d out of range", r.Port)
		}
		if r.Action != "accept" && r.Action != "drop" {
			return fault.User(fault.Invalid, "err.detail.gateway.firewall_action_accept_drop", nil, "firewall action must be accept or drop")
		}
		if strings.ContainsAny(r.SourceCIDR, ";|\n\r{}") {
			return fault.User(fault.Invalid, "err.detail.gateway.unsafe_characters_in_source_cidr", nil, "unsafe characters in source_cidr")
		}
		if r.SourceCIDR != "" {
			pfx, err := netip.ParsePrefix(r.SourceCIDR)
			if err != nil {
				return fault.User(fault.Invalid, "err.detail.gateway.invalid_source_cidr", map[string]string{"source_cidr": fmt.Sprint(r.SourceCIDR)}, "invalid source_cidr %q: %v", r.SourceCIDR, err)
			}
			if r.Action == "drop" && pfx.Addr().IsLoopback() {
				return fault.User(fault.SafetyCheck, "err.detail.gateway.cannot_drop_loopback_traffic", map[string]string{"name": fmt.Sprint(r.SourceCIDR)}, "cannot drop loopback traffic (%s)", r.SourceCIDR)
			}
		}
		if r.Action == "drop" && r.Proto == "tcp" {
			if r.Port == sshPort {
				return fault.User(fault.SafetyCheck, "err.detail.gateway.cannot_drop_ssh_port", map[string]string{"port": fmt.Sprint(sshPort)}, "cannot drop SSH port %d", sshPort)
			}
			if floor.HubPort > 0 && r.Port == floor.HubPort {
				return fault.User(fault.SafetyCheck, "err.detail.gateway.cannot_drop_hub_tunnel_port", map[string]string{"port": fmt.Sprint(floor.HubPort)}, "cannot drop Hub tunnel port %d", floor.HubPort)
			}
		}
	}
	return nil
}

// Render builds an atomic nftables script for table inet airctl.
func Render(rules []Rule, floor FloorConfig) (string, error) {
	if err := ValidateRules(rules, floor); err != nil {
		return "", err
	}
	sshPort := floor.SSHPort
	if sshPort == 0 {
		sshPort = 22
	}
	var b strings.Builder
	b.WriteString("table inet airctl\n")
	b.WriteString("delete table inet airctl\n")
	b.WriteString("table inet airctl {\n")
	b.WriteString("  chain input {\n")
	b.WriteString("    type filter hook input priority 0; policy drop;\n")
	b.WriteString("    iifname \"lo\" accept\n")
	b.WriteString("    ct state established,related accept\n")
	fmt.Fprintf(&b, "    tcp dport %d accept\n", sshPort)
	if floor.HubPort > 0 {
		fmt.Fprintf(&b, "    tcp dport %d accept\n", floor.HubPort)
	}
	for _, r := range rules {
		if r.SourceCIDR != "" {
			pfx, _ := netip.ParsePrefix(r.SourceCIDR)
			family := "ip"
			if pfx.Addr().Is6() {
				family = "ip6"
			}
			fmt.Fprintf(&b, "    %s saddr %s %s dport %d %s\n", family, pfx.String(), r.Proto, r.Port, r.Action)
		} else {
			fmt.Fprintf(&b, "    %s dport %d %s\n", r.Proto, r.Port, r.Action)
		}
	}
	b.WriteString("  }\n}\n")
	return b.String(), nil
}

// Manager applies nftables policies with an automatic 60-second rollback timer.
type Manager struct {
	ConfirmWindow time.Duration
	RunNFT        func(ctx context.Context, script string) error

	guard      genguard.Guard
	active     string
	pending    string
	timer      *time.Timer
	rollbacked int
}

func (m *Manager) applyScript(ctx context.Context, script string) error {
	if m.RunNFT != nil {
		return m.RunNFT(ctx, script)
	}
	_, err := execx.Run(ctx, []string{"nft", "-f", "-"}, execx.Options{Stdin: []byte(script)})
	return err
}

// Apply renders and applies rules, arming a generation-guarded rollback timer
// to restore the previous ruleset unless Confirm is called within ConfirmWindow.
func (m *Manager) Apply(ctx context.Context, rules []Rule, floor FloorConfig) error {
	script, err := Render(rules, floor)
	if err != nil {
		return err
	}
	win := m.ConfirmWindow
	if win <= 0 {
		win = DefaultConfirmWindow
	}
	_, err = m.guard.Advance(func(gen uint64) error {
		if err := m.applyScript(ctx, script); err != nil {
			return err
		}
		if m.timer != nil {
			m.timer.Stop()
		}
		prev := m.active
		m.pending = script
		m.timer = time.AfterFunc(win, func() {
			m.guard.RunIfCurrent(gen, func() {
				m.pending = ""
				m.timer = nil
				m.rollbacked++
				restore := prev
				if restore == "" {
					restore = "delete table inet airctl\n"
				}
				_ = m.applyScript(context.Background(), restore)
			})
		})
		return nil
	})
	return err
}

// Confirm commits the pending ruleset and cancels the auto-rollback timer.
func (m *Manager) Confirm() bool {
	return m.guard.Commit(func(uint64) {
		if m.timer != nil {
			m.timer.Stop()
			m.timer = nil
		}
		m.active = m.pending
		m.pending = ""
	})
}
