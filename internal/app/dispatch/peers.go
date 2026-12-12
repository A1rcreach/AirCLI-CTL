package dispatch

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Peers resolves the daemon's callers (refactor-plan T-08): uid 0 is
// local root, the CTL service's uid (its unix connection, or the TCP
// link admitted with the link key) is the CTL service; nobody else.
type Peers struct {
	CTLUID  uint32
	CTLUser string
}

// Resolve resolves a connection's peer.
func (p Peers) Resolve(_ context.Context, peer access.Peer) (access.Subject, error) {
	switch {
	case peer.Link != "":
		return access.Subject{UID: peer.UID, PID: peer.PID}, fault.New(fault.Denied, "unknown link %q", peer.Link)
	case peer.UID == 0:
		return access.Subject{UID: 0, PID: peer.PID, User: access.Root, Host: access.Root}, nil
	case p.CTLUser != "" && peer.UID == p.CTLUID:
		return access.Subject{UID: peer.UID, PID: peer.PID, User: access.CTLService, Host: p.CTLUser}, nil
	}
	return access.Subject{UID: peer.UID, PID: peer.PID}, fault.New(fault.Denied, "uid %d is neither root nor the CTL service", peer.UID)
}
