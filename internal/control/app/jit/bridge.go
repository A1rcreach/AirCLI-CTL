package jit

import (
	"context"
	"strings"
)

// Bridge adapts Module (+ LiveSessions) to the transport SessionLifecycle
// contract used by remote CLI and web session channels. Local CLI does not
// use Bridge: its grants bind to sticky cli-op:<user>, not transport End.
type Bridge struct {
	Module *Module
	Live   *LiveSessions
}

// Enter registers a transport session as alive.
func (b Bridge) Enter(sessionID string) (leave func()) {
	if b.Live == nil {
		return func() {}
	}
	return b.Live.Enter(sessionID)
}

// End revokes every JIT grant bound to sessionID.
// A closed store during process shutdown is treated as success: connections
// may still be draining after the DB is closed, and orphans are reclaimed
// on the next process start.
func (b Bridge) End(ctx context.Context, sessionID string) error {
	if b.Module == nil {
		return nil
	}
	err := b.Module.RevokeBySession(ctx, sessionID)
	if isStoreClosed(err) {
		return nil
	}
	return err
}

func isStoreClosed(err error) bool {
	return err != nil && strings.Contains(err.Error(), "database is closed")
}
