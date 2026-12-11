// Package daemon is the airctld transport: socket activation, kernel peer
// credentials and request framing. Dispatch, authorization and audit
// belong to app/core.
package daemon

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/dispatch"
	"golang.org/x/sys/unix"
)

// ActivatedListener returns the single socket passed by systemd
// (LISTEN_FDS=1, LISTEN_PID=getpid, fd 3).
func ActivatedListener() (*net.UnixListener, error) {
	pid, _ := strconv.Atoi(os.Getenv("LISTEN_PID"))
	n, _ := strconv.Atoi(os.Getenv("LISTEN_FDS"))
	os.Unsetenv("LISTEN_PID")
	os.Unsetenv("LISTEN_FDS")
	os.Unsetenv("LISTEN_FDNAMES")
	if pid != os.Getpid() || n != 1 {
		return nil, fmt.Errorf("not socket-activated (LISTEN_PID=%d LISTEN_FDS=%d)", pid, n)
	}
	unix.CloseOnExec(3)
	f := os.NewFile(3, "airctl.socket")
	l, err := net.FileListener(f)
	f.Close()
	if err != nil {
		return nil, err
	}
	ul, ok := l.(*net.UnixListener)
	if !ok {
		l.Close()
		return nil, errors.New("activated socket is not a unix socket")
	}
	return ul, nil
}

// Listen creates a unix socket at path (tests and manual runs).
func Listen(path string, mode os.FileMode) (*net.UnixListener, error) {
	_ = os.Remove(path)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, mode); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// PeerCred reads SO_PEERCRED from a unix connection.
func PeerCred(c *net.UnixConn) (dispatch.Peer, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return dispatch.Peer{}, err
	}
	var cred *unix.Ucred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return dispatch.Peer{}, err
	}
	if serr != nil {
		return dispatch.Peer{}, serr
	}
	return dispatch.Peer{UID: cred.Uid, GID: cred.Gid, PID: cred.Pid}, nil
}

// Notify sends a state string to systemd's notify socket, if any.
func Notify(state string) error {
	addr := os.Getenv("NOTIFY_SOCKET")
	if addr == "" {
		return nil
	}
	if addr[0] == '@' {
		addr = "\x00" + addr[1:]
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: addr, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write([]byte(state))
	return err
}
