package wiring

import "github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"

// controlContracts describes the control process at capability boundaries.
// A few read-side/storage components are separate graph nodes so that
// dependencies follow the actual narrow interfaces rather than package names.
func controlContracts() []module.Contract {
	return []module.Contract{
		{Name: "control.adapters", Provides: []string{"control.store", "clock", "ids", "machine.link", "host.directory", "passwords", "sealer", "signing.keys", "notify.channels", "gateway.adapter", "acme.client"}},
		{Name: "identity.directory", Owns: []string{"identity.accounts", "identity.groups", "identity.account-attrs"}, Provides: []string{"identity.accounts.read"}, Requires: []string{"control.store"}},
		{Name: "notification.store", Owns: []string{"notification.records", "notification.reads", "notification.events", "notification.deliveries"}, Provides: []string{"notification.repository"}, Requires: []string{"control.store"}},
		{Name: "notification.inbox", Provides: []string{"notification.unread"}, Requires: []string{"notification.repository"}},
		{Name: "secret.metadata", Owns: []string{"secret.metadata-records"}, Provides: []string{"secret.metadata"}, Requires: []string{"control.store"}},
		{Name: "cert.metadata", Owns: []string{"cert.site-records"}, Provides: []string{"cert.metadata"}, Requires: []string{"control.store"}},
		{Name: "system.events", Owns: []string{"event.stream"}, Provides: []string{"events.publisher"}, Requires: []string{"control.store", "clock"}},
		{Name: "identity", Owns: []string{"identity.sessions", "identity.api-tokens"}, Provides: []string{"identity.operations"}, Requires: []string{"control.store", "clock", "ids", "host.directory", "passwords", "sealer", "identity.accounts.read", "notification.unread", "policy.pdp", "setting.values"}},
		{Name: "sso", Owns: []string{"sso.accounts", "sso.sessions", "sso.keys", "sso.oidc"}, Provides: []string{"sso.operations", "sso.ticket-keys"}, Requires: []string{"control.store", "clock", "ids", "passwords", "sealer", "signing.keys"}},
		{Name: "notify", Provides: []string{"notifications.send"}, Requires: []string{"notification.repository", "policy.members", "notify.channels", "policy.pdp", "clock"}},
		{Name: "authz", Provides: []string{"policy.pdp"}, Requires: []string{"control.store", "clock"}},
		{Name: "policy.directory", Provides: []string{"policy.members"}, Requires: []string{"control.store", "identity.accounts.read"}},
		{Name: "policy", Owns: []string{"access.roles", "access.role-versions", "access.grants", "access.template-notices"}, Provides: []string{"policy.roles"}, Requires: []string{"control.store", "clock", "ids", "identity.accounts.read", "policy.pdp", "notifications.send", "events.publisher"}},
		{Name: "setting", Owns: []string{"settings.values", "settings.account-values", "settings.policies"}, Provides: []string{"setting.values"}, Requires: []string{"control.store", "machine.link"}},
		{Name: "audit.authz", Owns: []string{"audit.chain"}, Provides: []string{"audit.records"}, Requires: []string{"control.store", "clock"}},
		{Name: "feed", Owns: []string{"event.cursor"}, Provides: []string{"events.feed"}, Requires: []string{"control.store", "clock", "machine.link", "events.publisher"}},
		{Name: "monitor", Owns: []string{"service.monitor.findings"}, Provides: []string{"service.monitor.findings"}, Requires: []string{"control.store", "clock", "notifications.send", "events.publisher"}},
		{Name: "reconcile", Owns: []string{"reconcile.drift"}, Provides: []string{"reconcile.run"}, Requires: []string{"control.store", "clock", "machine.link", "notifications.send", "events.publisher", "setting.values", "service.records"}},
		{Name: "service", Owns: []string{"service.records", "service.grants", "service.compose-versions"}, Provides: []string{"service.records", "service.redelivery"}, Requires: []string{"control.store", "clock", "machine.link", "events.publisher", "notifications.send", "secret.metadata"}},
		{Name: "account", Provides: []string{"account.operations"}, Requires: []string{"control.store", "clock", "machine.link", "identity.accounts.read", "sshkey.operations", "events.publisher"}},
		{Name: "sshkey", Owns: []string{"sshkey.records"}, Provides: []string{"sshkey.operations"}, Requires: []string{"control.store", "clock", "machine.link", "events.publisher"}},
		{Name: "secret", Provides: []string{"secret.operations"}, Requires: []string{"control.store", "clock", "machine.link", "events.publisher", "notifications.send", "service.redelivery", "secret.metadata"}},
		{Name: "access", Provides: []string{"access.operations"}, Requires: []string{"policy.pdp", "identity.operations"}},
		{Name: "sshd", Provides: []string{"sshd.operations"}, Requires: []string{"control.store", "machine.link", "events.publisher"}},
		{Name: "telemetry", Owns: []string{"node.telemetry"}, Provides: []string{"node.telemetry"}, Requires: []string{"control.store", "clock", "notifications.send"}},
		{Name: "jit", Owns: []string{"jit.grants"}, Provides: []string{"jit.operations"}, Requires: []string{"control.store", "clock", "ids"}},
		{Name: "runtime", Provides: []string{"runtime.operations"}, Requires: []string{"control.store", "machine.link", "secret.metadata", "events.publisher"}},
		{Name: "gateway", Owns: []string{"gateway.sites", "gateway.applied-state"}, Provides: []string{"gateway.operations", "gateway.changed"}, Requires: []string{"control.store", "clock", "machine.link", "gateway.adapter", "cert.metadata", "notifications.send", "events.publisher"}},
		{Name: "cert", Owns: []string{"cert.acme-orders", "cert.remote-cli-flow"}, Provides: []string{"cert.operations"}, Requires: []string{"control.store", "clock", "machine.link", "acme.client", "cert.metadata", "gateway.changed", "notifications.send", "events.publisher", "setting.values"}},
		{Name: "node", Owns: []string{"node.directory", "node.tokens", "node.desired", "node.sync-jobs", "node.restore-jobs", "node.platform-keys"}, Provides: []string{"node.operations"}, Requires: []string{"control.store", "clock", "ids"}},
		{Name: "discovery", Owns: []string{"discovery.ignored", "discovery.bookkeeping"}, Provides: []string{"discovery.operations"}, Requires: []string{"control.store", "clock", "ids", "machine.link", "setting.values", "service.records"}},
		{Name: "plugin", Provides: []string{"plugin.configuration"}, Requires: []string{"control.store"}},
	}
}
