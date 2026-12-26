package jit

import (
	"context"
	"errors"

	djit "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/jit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// Bridge adapts Module (+ LiveSessions) to the transport SessionLifecycle
// contract used by remote CLI and web session channels. Local CLI does not
// use Bridge: its grants bind to the operator account, not transport End.
type Bridge struct {
	Module *Module
	Live   *LiveSessions
	// Stopping reports whether process shutdown has begun. A closed store
	// is ignored only then: connections may drain after the DB closes, and
	// transport grants are reclaimed on the next start.
	Stopping func() bool
}

// Enter registers a transport session as alive.
func (b Bridge) Enter(sessionID string) (leave func()) {
	if b.Live == nil {
		return func() {}
	}
	return b.Live.Enter(sessionID)
}

// End revokes every JIT grant bound to this transport session.
func (b Bridge) End(ctx context.Context, sessionID string) error {
	if b.Module == nil {
		return nil
	}
	err := b.Module.RevokeBinding(ctx, djit.BindingTransport, sessionID)
	if err == nil {
		return nil
	}
	if errors.Is(err, port.ErrStoreClosed) && b.Stopping != nil && b.Stopping() {
		return nil
	}
	b.Module.log().Error("jit transport end revoke failed; grant stays reconcilable", "session_id", sessionID, "err", err)
	return err
}
