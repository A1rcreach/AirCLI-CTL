package module

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
)

// Effect is what an operation does to state.
type Effect int

// Effects.
const (
	// Read changes nothing.
	Read Effect = iota + 1
	// Local writes only the module's own bookkeeping tables (no host
	// effect): audited and serialized by the store, not journaled.
	Local
	// Journaled writes run as a journal operation of the op's name: they
	// are serialized and recoverable after a crash.
	Journaled
)

func (e Effect) String() string {
	switch e {
	case Read:
		return "read"
	case Local:
		return "local"
	case Journaled:
		return "journaled"
	}
	return "invalid"
}

// Write reports whether the effect mutates state.
func (e Effect) Write() bool { return e == Local || e == Journaled }

// OpDef is one row of a module's operation table: the single place an
// operation's name, policy class, effect, resource loader, handler and
// (for journaled ops) crash recovery are declared. The API surface, the
// policy classes and the CLI are checked against these tables.
type OpDef struct {
	Op     api.Op
	Class  access.Class
	Effect Effect
	// Confirm marks a sensitive operation: a delegated (web) request must
	// carry confirm equal to the op name or the dispatcher refuses it
	// (AIR-INVALID); the CLI asks [y/N] itself.
	Confirm bool
	// Recover decides an unfinished operation at daemon start (journaled
	// ops only; the zero value rolls back).
	Recover  journal.Recoverer
	Resource ResourceLoader
	Handler  Handler
}
