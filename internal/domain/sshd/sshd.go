// Package sshd holds the daemon's side of the allow-listed sshd settings:
// the safety floor a rendered drop-in must pass and the parsers of what
// the machine has. Validating a request and rendering the drop-in are the
// CTL service's (control/domain/sshd).
package sshd

import (
	"fmt"
	"regexp"
	"strings"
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
			return fmt.Errorf("line %d: want a name and a value", i+1)
		}
		a, ok := Allowed[strings.ToLower(f[0])]
		if !ok {
			return fmt.Errorf("line %d: %s is not allow-listed", i+1, f[0])
		}
		if !a.Re.MatchString(strings.ToLower(f[1])) {
			return fmt.Errorf("line %d: invalid value %q for %s", i+1, f[1], a.Name)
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
