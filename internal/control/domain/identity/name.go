package identity

import (
	"regexp"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

var nameRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// Reserved names: root is not an account; the control service and the remote
// CLI entry present accounts and are none.
const (
	Root       = "root"
	CTLService = "control-service"
	RemoteCLI  = "remote-cli"
)

// ValidName checks an account, group, or host user name (POSIX rules).
func ValidName(s, what string) error {
	if !nameRe.MatchString(s) {
		return fault.User(fault.Invalid, "err.detail.host.invalid_name", map[string]string{"what": what, "name": s}, "invalid %s %q", what, s)
	}
	return nil
}

// ValidNote checks a single-line human note (max 200 bytes).
func ValidNote(n string) error {
	if len(n) > 200 || strings.ContainsAny(n, "\n\r") {
		return fault.User(fault.Invalid, "err.detail.access.note_one_line_most_200_characters", nil, "note: one line, at most 200 characters")
	}
	return nil
}

// ValidAttrKey validates a custom identity attribute key, keeping it aligned
// with policy/cond.go's reference syntax and preventing shadowing of built-in
// subject.* fields (user, host, groups).
func ValidAttrKey(k string) error {
	if k == "" {
		return fault.User(fault.Invalid, "err.detail.identity.key_required", nil, "key required")
	}
	switch k {
	case "user", "host", "groups":
		return fault.User(fault.Invalid, "err.detail.identity.attr_key_reserved", map[string]string{"key": k}, "attribute key %q is reserved", k)
	}
	if !validate.AttrKey(k) {
		return fault.User(fault.Invalid, "err.detail.identity.attr_key_invalid", map[string]string{"key": k}, "invalid attribute key %q", k)
	}
	return nil
}

// ValidAttrValue validates an identity attribute value (max 256 bytes, no control characters).
func ValidAttrValue(v string) error {
	if len(v) > 256 {
		return fault.User(fault.Invalid, "err.detail.identity.attr_value_invalid", nil, "attribute value must be at most 256 bytes without control characters")
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] == 0x7f {
			return fault.User(fault.Invalid, "err.detail.identity.attr_value_invalid", nil, "attribute value contains control character 0x%02x", v[i])
		}
	}
	return nil
}
