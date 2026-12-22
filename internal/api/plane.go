package api

import "strings"

// controlModules are the modules the control plane (the control service)
// owns: accounts and sign-in, authorization and its audit, the inbox, services
// (contracts, grants; the machine side runs as plans), host users,
// groups and SSH keys (likewise), monitor findings and history, the System
// section, certificates. Every other operation is the host agent's; the control service
// forwards it over the link.
//
// Prefix "service." covers the service domain. Host-owned ops under that
// prefix are listed in hostExceptions (scan/check/observe/discovery run on
// the machine; findings and history stay on the control plane).
var controlModules = []string{"identity.", "sso.", "jit.", "access.", "audit.authz.", "sshd.", "notify.", "system.config.", "setting.", "system.events", "reconcile.", "service.", "runtime.", "system.status", "host_user.", "group.", "sshkey.", "secret.", "gateway.", "cert.", "node."}

// hostExceptions are operations whose names sit under a controlModules
// prefix but which the host agent owns and executes locally.
var hostExceptions = map[Op]struct{}{
	OpServiceDiscoveryItems:     {},
	OpServiceDiscoveryConfigGet: {},
	OpServiceDiscoveryConfigSet: {},
	OpServiceMonitorScan:        {},
	OpServiceMonitorCheck:       {},
	OpServiceMonitorObserve:     {},
}

// Control reports whether the control plane owns op.
func (o Op) Control() bool {
	if _, ok := hostExceptions[o]; ok {
		return false
	}
	for _, p := range controlModules {
		if strings.HasPrefix(string(o), p) {
			return true
		}
	}
	return false
}

// nodeLocalPrefixes are the control-plane operations whose data lives on
// the node that runs them. A remote NodeID forwards only these.
var nodeLocalPrefixes = []string{"service.", "runtime.", "host_user.", "group.", "sshkey.", "secret.", "sshd.", "cert.", "reconcile."}

// NodeLocal reports whether op executes on a node. Hub-global operations
// ignore a remote NodeID and stay on the Hub.
func (o Op) NodeLocal() bool {
	if _, ok := hostExceptions[o]; ok {
		return true
	}
	if !o.Control() {
		return true
	}
	for _, p := range nodeLocalPrefixes {
		if strings.HasPrefix(string(o), p) {
			return true
		}
	}
	return o == OpSystemStatus || o == OpSystemConfigShow
}
