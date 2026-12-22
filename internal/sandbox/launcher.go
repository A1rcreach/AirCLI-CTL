package sandbox

import (
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Launcher turns a command into the command that runs it confined by a
// policy. Callers know only this: the enforcement behind it can change.
type Launcher interface {
	Command(p Policy, argv []string) ([]string, error)
}

// Landlock is the Landlock launcher: argv runs as "<Self> sandbox-exec
// --parent <Parent> --policy <json> -- argv…", which enters the policy
// (Enter) and execs argv. A kernel without Landlock is refused here,
// before anything is started (fail closed).
type Landlock struct {
	// Self is the airctl program ("/proc/self/exe": the running binary,
	// even after its file was replaced).
	Self string
	// Parent is the process starting the command (sandbox-exec exits when
	// it is no longer its parent).
	Parent int
}

// Command wraps argv.
func (l Landlock) Command(p Policy, argv []string) ([]string, error) {
	if err := p.Check(); err != nil {
		return nil, err
	}
	if len(argv) == 0 {
		return nil, fault.User(fault.Invalid, "err.detail.host.sandbox_no_command", nil, "sandbox: no command")
	}
	if ABI() < 1 {
		return nil, fault.User(fault.Unsupported, "err.detail.host.sandbox_kernel_landlock_disabled_started_unconfi", map[string]string{"name": fmt.Sprint(argv[0])}, "sandbox: the kernel has no Landlock (or it is disabled): %s is not started unconfined", argv[0])
	}
	b, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	return append([]string{l.Self, "sandbox-exec", "--parent", strconv.Itoa(l.Parent), "--policy", string(b), "--"}, argv...), nil
}

// Describe names the enforcement for a status ("landlock ABI 6"; "" when
// the kernel has none).
func (Landlock) Describe() string {
	if v := ABI(); v > 0 {
		return "landlock ABI " + strconv.Itoa(v)
	}
	return ""
}
