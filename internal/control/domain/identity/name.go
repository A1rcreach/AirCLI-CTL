package identity

import (
	"regexp"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

var nameRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// Reserved names: root is not an account; the control service and the remote
// CLI entry present accounts and are none.
const (
	Root       = "root"
	CTLService = "control-service"
	RemoteCLI  = "remote-cli"
)

// ValidName checks an account or host user name (POSIX rules).
func ValidName(s, what string) error {
	if !nameRe.MatchString(s) {
		return fault.User(fault.Invalid, "err.detail.host.invalid_name", map[string]string{"what": what, "name": s}, "invalid %s %q", what, s)
	}
	return nil
}
