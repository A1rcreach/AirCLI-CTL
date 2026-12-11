// Package port (L2) declares what the application layer needs from the
// outside world: repositories, systemd, files, accounts, processes. It
// holds only interfaces and data types; the application owns their
// semantics and the adapters (L3) implement them. Only the composition
// root knows which adapter backs which port.
package port
