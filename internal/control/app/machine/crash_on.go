//go:build crashtest

package machine

import (
	"os"
	"strings"
	"syscall"
)

// crashFile names the crash point for crash tests ("ctl.plan:before",
// "ctl.plan:after", or "ctl.plan:commit": a committed plan whose business
// change is not applied yet); only binaries built with -tags crashtest contain
// this hook. The CTL service cannot remove the file (it is root's); the
// test does.
const crashFile = "/run/airctl-crashpoint"

func crashpoint(point string) {
	b, err := os.ReadFile(crashFile)
	if err != nil || strings.TrimSpace(string(b)) != "ctl.plan:"+point {
		return
	}
	_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
	select {}
}
