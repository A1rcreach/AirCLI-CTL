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
	// Confirm is the confirmation tier a delegated (web) request must
	// carry: none for reads, click for ordinary writes, hold for
	// high-risk ones (the dispatcher refuses a mismatch with AIR-INVALID;
	// the CLI asks [y/N] itself).
	Confirm Confirm
	// Recover decides an unfinished operation at daemon start (journaled
	// ops only; the zero value rolls back).
	Recover  journal.Recoverer
	Resource ResourceLoader
	Handler  Handler
}

// Confirm is the confirmation tier of an operation on the web.
type Confirm int

// Tiers.
const (
	// ConfirmNone: reads.
	ConfirmNone Confirm = iota
	// ConfirmClick: ordinary create/change/delete; a click and a
	// confirmation bubble.
	ConfirmClick
	// ConfirmHold: high-risk (deleting users, root-level policy, sudo,
	// sshd, approvals, secret removal); press and hold.
	ConfirmHold
	// ConfirmUpstream: the confirmation was asked upstream, by the CTL
	// service on the business operation the request carries out; only
	// for link-only operations (plan.apply), which no account sends.
	ConfirmUpstream
	// ConfirmInternal: no one confirms; the daemon's own loops issue the
	// operation (internal-only class), never a client.
	ConfirmInternal
)

func (c Confirm) String() string {
	switch c {
	case ConfirmNone:
		return "none"
	case ConfirmClick:
		return "click"
	case ConfirmHold:
		return "hold"
	case ConfirmUpstream:
		return "upstream"
	case ConfirmInternal:
		return "internal"
	}
	return "invalid"
}

// Token is what a delegated request sends as confirm: "<tier>:<op>"
// ("" for reads).
func (c Confirm) Token(op api.Op) string {
	if c == ConfirmNone || c == ConfirmUpstream || c == ConfirmInternal {
		return ""
	}
	return c.String() + ":" + string(op)
}
