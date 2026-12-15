package api

import "strings"

// controlModules are the modules the control plane (the CTL service)
// owns: accounts and sign-in, authorization and its audit, the inbox, services
// (contracts, approvals; the machine side runs as plans), host users,
// groups and SSH keys (likewise), monitor findings and the System
// section, certificates. Every other operation is the daemon's; the CTL service
// forwards it over the link.
var controlModules = []string{"identity.", "policy.", "audit.authz.", "sshd.", "notify.", "system.config.", "setting.", "system.events", "reconcile.", "service.", "runtime.", "system.status", "user.", "group.", "sshkey.", "secret.", "gateway.", "monitor.findings", "cert."}

// Control reports whether the control plane owns op.
func (o Op) Control() bool {
	for _, p := range controlModules {
		if strings.HasPrefix(string(o), p) {
			return true
		}
	}
	return false
}
