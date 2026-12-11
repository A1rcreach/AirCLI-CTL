//go:build crashtest

package journal

import (
	"os"
	"strings"
	"syscall"
)

// CrashFile names the crash point "<op type>:<state>" for crash tests.
// Only binaries built with -tags crashtest contain this hook.
const CrashFile = "/run/airctl-crashpoint"

func crashpoint(typ, state string) {
	b, err := os.ReadFile(CrashFile)
	if err != nil || strings.TrimSpace(string(b)) != typ+":"+state {
		return
	}
	_ = os.Remove(CrashFile)
	_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
	select {}
}
