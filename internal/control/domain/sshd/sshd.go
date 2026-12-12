// Package sshd holds the CTL service's side of the allow-listed sshd
// settings: validating a requested setting and rendering airctl's
// drop-in. The daemon checks the rendered drop-in against its own copy of
// the allow list (its safety floor, domain/sshd).
package sshd

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// DropInName is the airctl-owned drop-in under /etc/ssh/sshd_config.d
// (the target of the sshd.fragment.apply intent).
const DropInName = "10-airctl.conf"

var yesNo = regexp.MustCompile(`^(yes|no)$`)
var num = regexp.MustCompile(`^[0-9]{1,5}$`)

// Allowed maps lowercase keys to their canonical name and value rule.
var Allowed = map[string]struct {
	Name string
	Re   *regexp.Regexp
}{
	"passwordauthentication":       {"PasswordAuthentication", yesNo},
	"kbdinteractiveauthentication": {"KbdInteractiveAuthentication", yesNo},
	"permitrootlogin":              {"PermitRootLogin", regexp.MustCompile(`^(no|prohibit-password|without-password)$`)},
	"clientaliveinterval":          {"ClientAliveInterval", num},
	"clientalivecountmax":          {"ClientAliveCountMax", num},
	"maxauthtries":                 {"MaxAuthTries", regexp.MustCompile(`^[1-9][0-9]?$`)},
	"logingracetime":               {"LoginGraceTime", num},
	"x11forwarding":                {"X11Forwarding", yesNo},
}

// Normalize validates a key/value and returns (lowercase key, value).
// PubkeyAuthentication is deliberately not settable (lockout guard), and
// PermitRootLogin=yes is not allowed.
func Normalize(key, value string) (string, string, error) {
	k := strings.ToLower(key)
	a, ok := Allowed[k]
	if !ok {
		return "", "", fault.New(fault.Invalid, "sshd key %q is not managed by airctl", key)
	}
	v := strings.ToLower(strings.TrimSpace(value))
	if !a.Re.MatchString(v) {
		return "", "", fault.New(fault.Invalid, "invalid value %q for %s", value, a.Name)
	}
	return k, v, nil
}

// Key is the lowercase key of a canonical name ("" when not allow-listed).
func Key(name string) string {
	k := strings.ToLower(name)
	if _, ok := Allowed[k]; !ok {
		return ""
	}
	return k
}

// Render produces drop-in content from managed settings.
func Render(settings map[string]string) string {
	keys := slices.Sorted(maps.Keys(settings))
	var b strings.Builder
	b.WriteString("# Managed by airctl (sshd set). Do not edit.\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "%s %s\n", Allowed[k].Name, settings[k])
	}
	return b.String()
}
