//go:build crashtest

package module

import (
	"os"
	"strings"
	"syscall"
)

// crashFile names the crash point for crash tests; only binaries built
// with -tags crashtest contain this hook. The control service cannot remove
// the file (it is root's); the test does.
const crashFile = "/run/airctl-crashpoint"

// Crashpoint kills the process when the crash file names one of points
// ("ctl.plan:before", "ctl.plan:before:service", "ctl.monitor:after"…).
func Crashpoint(points ...string) {
	b, err := os.ReadFile(crashFile)
	if err != nil {
		return
	}
	s := strings.TrimSpace(string(b))
	for _, p := range points {
		if s == p {
			_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
			select {}
		}
	}
}
