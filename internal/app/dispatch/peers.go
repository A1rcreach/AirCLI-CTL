package dispatch

import (
	"context"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Peers resolves the host agent's callers (refactor-plan T-08): uid 0 is
// local root, the control service's uid (its unix connection, or the TCP
// link admitted by its client certificate) is the control service; nobody
// else.
type Peers struct {
	CTLUID  uint32
	CTLUser string
}

// Resolve resolves a connection's peer.
func (p Peers) Resolve(_ context.Context, peer access.Peer) (access.Subject, error) {
	switch {
	case peer.UID == 0:
		return access.Subject{UID: 0, PID: peer.PID, User: access.Root, Host: access.Root}, nil
	case p.CTLUser != "" && peer.UID == p.CTLUID:
		return access.Subject{UID: peer.UID, PID: peer.PID, User: access.CTLService, Host: p.CTLUser}, nil
	}
	return access.Subject{UID: peer.UID, PID: peer.PID}, fault.User(fault.Denied, "err.detail.service.uid_neither_root_nor_control_service", map[string]string{"uid": fmt.Sprint(peer.UID)}, "uid %d is neither root nor the control service", peer.UID)
}
