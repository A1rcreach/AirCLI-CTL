// Package peercred reads the kernel credentials of the process at the
// other end of a unix socket (SO_PEERCRED). The host agent uses it to know
// who connected to api.sock; the web bridge uses it to know the gateway
// connected to its socket.
package peercred

import (
	"net"

	"golang.org/x/sys/unix"
)

// Cred is the peer's uid, gid and pid as the kernel recorded them at
// connect time.
type Cred struct {
	UID uint32
	GID uint32
	PID int32
}

// Of reads SO_PEERCRED from a unix connection.
func Of(c *net.UnixConn) (Cred, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return Cred{}, err
	}
	var cred *unix.Ucred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return Cred{}, err
	}
	if serr != nil {
		return Cred{}, serr
	}
	return Cred{UID: cred.Uid, GID: cred.Gid, PID: cred.Pid}, nil
}
