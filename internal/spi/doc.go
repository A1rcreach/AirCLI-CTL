// Package spi (L2) is the host agent's service provider interface: the only
// way it touches the machine. It holds the interfaces and data types of
// the machine primitives (files, units and unit files, backends,
// processes and ports, host accounts, credentials, sshd, the reverse
// proxy's admin interface, file tree watching and scanning, containers,
// packages, link key files) and nothing else; the default
// implementations are internal/host/*, the test doubles
// internal/testkit/hostfake. Only the composition root picks which
// implementation backs which interface. Bookkeeping (exec_log,
// operations, owned, events) is the layer above's: no implementation
// imports the store.
package spi
