// Package journald writes structured entries to the systemd journal over
// its native datagram socket (used to anchor the audit chain head).
package journald

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Socket is the journald native protocol socket.
const Socket = "/run/systemd/journal/socket"

// Anchor implements ports.Anchor.
type Anchor struct {
	Socket string
}

// Write sends MESSAGE_ID=airctl-audit-anchor with the head seq and hash.
func (a *Anchor) Write(seq int64, hash string) error {
	sock := a.Socket
	if sock == "" {
		sock = Socket
	}
	fields := []string{
		"MESSAGE=airctl audit head seq=" + strconv.FormatInt(seq, 10) + " hash=" + hash,
		"MESSAGE_ID=airctl-audit-anchor",
		"PRIORITY=5",
		"SYSLOG_IDENTIFIER=airctl",
		"AIRCTL_AUDIT_SEQ=" + strconv.FormatInt(seq, 10),
		"AIRCTL_AUDIT_HASH=" + hash,
	}
	for _, f := range fields {
		if strings.ContainsAny(f, "\n") {
			return fmt.Errorf("newline in journal field")
		}
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write([]byte(strings.Join(fields, "\n") + "\n"))
	return err
}
