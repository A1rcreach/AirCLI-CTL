// Package sdnotify sends service state to systemd (sd_notify) for units of
// Type=notify: READY=1 once a service serves, so a start job (and the
// install or restart waiting on it) completes only then.
package sdnotify

import (
	"net"
	"os"
)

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
