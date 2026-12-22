// Package secret holds the control service's pure rules about secrets: the
// bounds of the note stored with one.
package secret

import (
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/redact"
)

// CheckNote refuses a note that is long, unprintable or looks like a
// secret itself (notes are stored and shown in clear).
func CheckNote(n string) error {
	if len(n) > 200 || redact.Carries(n) || strings.ContainsFunc(n, func(r rune) bool { return r < 0x20 }) {
		return fault.User(fault.Invalid, "err.detail.secret.note_most_200_printable_bytes_look", nil, "the note must be at most 200 printable bytes and must not look like a secret")
	}
	return nil
}
