package policy

import (
	"regexp"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

var serviceRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// ValidServiceName checks a service name a selector names.
func ValidServiceName(s string) error {
	if !serviceRe.MatchString(s) {
		return fault.New(fault.Invalid, "invalid service name %q (lowercase letters, digits, '-')", s)
	}
	return nil
}
