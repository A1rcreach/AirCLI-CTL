// Package journald writes structured entries to the systemd journal over
// its native datagram socket (every exec_log record is sent there).
package journald

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/audit"
)

// Socket is the journald native protocol socket.
const Socket = "/run/systemd/journal/socket"

// Sink implements port.ExecSink: one journald record per exec_log record.
type Sink struct {
	Socket string
}

// Write sends one exec_log record as MESSAGE_ID=airctl-exec-log with its
// seq and hash (the chain can be checked against the journal).
func (a *Sink) Write(e audit.Entry) error {
	sock := a.Socket
	if sock == "" {
		sock = Socket
	}
	fields := []string{
		fmt.Sprintf("MESSAGE=airctl exec_log seq=%d %s %s request=%s outcome=%s %s hash=%s", e.Seq, e.Phase, e.Op, e.RequestID, e.Outcome, e.Code, e.Hash),
		"MESSAGE_ID=airctl-exec-log",
		"PRIORITY=5",
		"SYSLOG_IDENTIFIER=airctl",
		"AIRCTL_EXEC_SEQ=" + strconv.FormatInt(e.Seq, 10),
		"AIRCTL_EXEC_PHASE=" + e.Phase,
		"AIRCTL_EXEC_REQUEST=" + e.RequestID,
		"AIRCTL_EXEC_HASH=" + e.Hash,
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
