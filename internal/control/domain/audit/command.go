package audit

import (
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/redact"
)

// MaxCommand bounds the command line a record holds.
const MaxCommand = 256

// Command is how a record holds a command line: the argv joined by
// spaces, values that look secret redacted, cut at MaxCommand bytes.
func Command(argv []string) string {
	s := redact.Line(strings.Join(argv, " "))
	if len(s) > MaxCommand {
		s = strings.ToValidUTF8(s[:MaxCommand], "") + "…"
	}
	return s
}
