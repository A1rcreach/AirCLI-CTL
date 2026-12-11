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

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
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
		return Ref{}, &validate.Error{Msg: "a secret reference has the form " + scheme + "<name>"}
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
		return &validate.Error{Msg: fmt.Sprintf("invalid secret name (lowercase letters, digits, . _ -, at most one /; %d characters given)", len(name))}
	}
	return nil
}

// String formats the reference.
func (r Ref) String() string { return scheme + r.Name }

// VersionPath is where version v of a secret lives:
// <state>/secrets/<name>/<v>.cred.
func VersionPath(stateDir string, r Ref, v int) string {
	return path.Join(stateDir, "secrets", r.Name, strconv.Itoa(v)+".cred")
}
