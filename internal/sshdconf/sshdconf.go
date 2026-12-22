// Package sshdconf is the syntax of airctl's sshd drop-in, shared by both
// planes: the allow list of managed settings, normalizing a requested
// setting and rendering the drop-in (the control service), and the safety
// floor every rendered drop-in must pass plus the parsers of what the
// machine has (the host agent). One table, so the two can never disagree.
package sshdconf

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
		return "", "", fault.User(fault.Invalid, "err.detail.host.sshd_key_managed_aircreach", map[string]string{"key": fmt.Sprint(key)}, "sshd key %q is not managed by AirCreach", key)
	}
	v := strings.ToLower(strings.TrimSpace(value))
	if !a.Re.MatchString(v) {
		return "", "", fault.User(fault.Invalid, "err.detail.host.invalid_value_for", map[string]string{"value": fmt.Sprint(value), "name": a.Name}, "invalid value %q for %s", value, a.Name)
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

// CheckDropIn is the machine safety floor of a rendered drop-in: every
// line is blank, a comment, or "Name value" with an allow-listed key and
// a value its rule accepts. PubkeyAuthentication is never allow-listed
// (lockout guard), nor PermitRootLogin yes.
func CheckDropIn(content string) error {
	for i, l := range strings.Split(content, "\n") {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		f := strings.Fields(t)
		if len(f) != 2 {
			return fault.User(fault.SafetyCheck, "err.detail.host.sshd_line_pair", map[string]string{"line": fmt.Sprint(i + 1)}, "line %d: want a name and a value", i+1)
		}
		a, ok := Allowed[strings.ToLower(f[0])]
		if !ok {
			return fault.User(fault.SafetyCheck, "err.detail.host.sshd_line_allow", map[string]string{"line": fmt.Sprint(i + 1), "name": f[0]}, "line %d: %s is not allow-listed", i+1, f[0])
		}
		if !a.Re.MatchString(strings.ToLower(f[1])) {
			return fault.User(fault.SafetyCheck, "err.detail.host.sshd_line_value", map[string]string{"line": fmt.Sprint(i + 1), "value": f[1], "name": a.Name}, "line %d: invalid value %q for %s", i+1, f[1], a.Name)
		}
	}
	return nil
}

// ParseDropIn reads managed settings back from drop-in content.
func ParseDropIn(content string) map[string]string {
	out := map[string]string{}
	for _, l := range strings.Split(content, "\n") {
		f := strings.Fields(l)
		if len(f) == 2 && !strings.HasPrefix(f[0], "#") {
			if _, ok := Allowed[strings.ToLower(f[0])]; ok {
				out[strings.ToLower(f[0])] = strings.ToLower(f[1])
			}
		}
	}
	return out
}

// ParseEffective parses `sshd -T` output (lowercase "key value" lines),
// keeping only allow-listed keys plus pubkeyauthentication.
func ParseEffective(out string) map[string]string {
	res := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		f := strings.SplitN(strings.TrimSpace(l), " ", 2)
		if len(f) != 2 {
			continue
		}
		if _, ok := Allowed[f[0]]; ok || f[0] == "pubkeyauthentication" {
			res[f[0]] = f[1]
		}
	}
	return res
}
