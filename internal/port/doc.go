// Package port (L2) declares the host agent's storage and its injected
// sources: the store and its repositories, the clock, ids, the exec sink
// and the release snapshots. It holds only interfaces and data types; the
// machine primitives are in internal/spi. Only the composition root knows
// which adapter backs which port.
package port
