// Package activation reads the sockets systemd passes a socket-activated
// service (sd_listen_fds(3)): LISTEN_PID must be this process, the
// LISTEN_FDS descriptors start at 3, LISTEN_FDNAMES names them
// (FileDescriptorName=, default the socket unit's name). The variables
// are cleared, so no child inherits them, and the descriptors are
// close-on-exec (a child gets one only when it is handed over).
package activation

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// First is the first passed descriptor.
const First = 3

// Socket is one passed socket.
type Socket struct {
	Name string
	File *os.File
}

// Sockets returns the passed sockets in order.
func Sockets() ([]Socket, error) {
	pid, _ := strconv.Atoi(os.Getenv("LISTEN_PID"))
	n, _ := strconv.Atoi(os.Getenv("LISTEN_FDS"))
	names := os.Getenv("LISTEN_FDNAMES")
	os.Unsetenv("LISTEN_PID")
	os.Unsetenv("LISTEN_FDS")
	os.Unsetenv("LISTEN_FDNAMES")
	if pid != os.Getpid() || n < 1 {
		return nil, fmt.Errorf("not socket-activated (LISTEN_PID=%d LISTEN_FDS=%d)", pid, n)
	}
	var list []string
	if names != "" {
		list = strings.Split(names, ":")
	}
	if len(list) != 0 && len(list) != n {
		return nil, fmt.Errorf("LISTEN_FDNAMES names %d sockets, LISTEN_FDS=%d", len(list), n)
	}
	out := make([]Socket, n)
	for i := range out {
		fd := First + i
		unix.CloseOnExec(fd)
		name := "unknown"
		if len(list) != 0 {
			name = list[i]
		}
		out[i] = Socket{Name: name, File: os.NewFile(uintptr(fd), name)}
	}
	return out, nil
}
