// Package sshd holds the allow-listed sshd settings airctl manages.
package sshd

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
)

// DropInName is the airctl-owned drop-in under /etc/ssh/sshd_config.d.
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
		return "", "", &validate.Error{Msg: fmt.Sprintf("sshd key %q is not managed by airctl", key)}
	}
	v := strings.ToLower(strings.TrimSpace(value))
	if !a.Re.MatchString(v) {
		return "", "", &validate.Error{Msg: fmt.Sprintf("invalid value %q for %s", value, a.Name)}
	}
	return k, v, nil
}

// Render produces drop-in content from managed settings.
func Render(settings map[string]string) string {
	keys := make([]string, 0, len(settings))
	for k := range settings {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("# Managed by airctl (sshd set). Do not edit.\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "%s %s\n", Allowed[k].Name, settings[k])
	}
	return b.String()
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
