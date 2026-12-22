// Package secretref is the syntax of secret references: the only place
// that parses or builds "secret://<name>". A reference names a secret;
// it never carries its value.
package secretref

import (
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

const scheme = "secret://"

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}(/[a-z0-9][a-z0-9._-]{0,62})?$`)

// Ref is a reference to a stored secret, for example
// secret://komari-agent/token.
type Ref struct{ Name string }

// Parse parses a reference. The error never repeats the input (a value
// pasted by mistake must not be echoed).
func Parse(s string) (Ref, error) {
	if !strings.HasPrefix(s, scheme) {
		return Ref{}, fault.User(fault.Invalid, "err.detail.secret.secret_reference_form_name", map[string]string{"form": fmt.Sprint(scheme)}, "a secret reference has the form %s<name>", scheme)
	}
	r := Ref{Name: strings.TrimPrefix(s, scheme)}
	if err := ValidName(r.Name); err != nil {
		return Ref{}, err
	}
	return r, nil
}

// ValidName checks a secret name: [a-z0-9][a-z0-9._-]{0,62}, optionally
// followed by one "/" and a second such segment.
func ValidName(name string) error {
	if !nameRe.MatchString(name) || strings.Contains(name, "..") {
		return fault.User(fault.Invalid, "err.detail.secret.invalid_secret_name_lowercase_letters_digits", map[string]string{"name": fmt.Sprint(len(name))}, "invalid secret name (lowercase letters, digits, . _ -, at most one /; %d characters given)", len(name))
	}
	return nil
}

// String formats the reference.
func (r Ref) String() string { return scheme + r.Name }

// VersionPath is where version v of a secret lives in the host agent's
// service secrets directory (layout.ServiceSecrets): <dir>/<name>/<v>.cred.
func VersionPath(dir string, r Ref, v int) string {
	return path.Join(dir, r.Name, strconv.Itoa(v)+".cred")
}

var refScanRe = regexp.MustCompile(regexp.QuoteMeta(scheme) + `([a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)?)`)

// ExtractRefs returns all unique secret://<name> references in raw text.
func ExtractRefs(raw string) []string {
	matches := refScanRe.FindAllStringSubmatch(raw, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := map[string]struct{}{}
	var out []string
	for _, m := range matches {
		if _, ok := seen[m[1]]; !ok {
			seen[m[1]] = struct{}{}
			out = append(out, m[1])
		}
	}
	return out
}

// ResolveText replaces secret://<name> references in raw using resolve.
func ResolveText(raw string, resolve func(name string) (string, error)) (string, error) {
	var firstErr error
	out := refScanRe.ReplaceAllStringFunc(raw, func(match string) string {
		if firstErr != nil {
			return match
		}
		name := strings.TrimPrefix(match, scheme)
		val, err := resolve(name)
		if err != nil {
			firstErr = err
			return match
		}
		return val
	})
	if firstErr != nil {
		return "", firstErr
	}
	return out, nil
}
