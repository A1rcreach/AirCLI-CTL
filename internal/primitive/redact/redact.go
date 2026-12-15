// Package redact makes free text safe to show (log lines, notification
// titles and bodies, notes): it masks secret-looking values and drops
// terminal control.
package redact

import (
	"regexp"
	"strings"
	"unicode"
)

var (
	pattern = regexp.MustCompile(`(?i)((?:token|secret|passw(?:or)?d?|apikey|api_key|auth|credential)[A-Za-z_]*["']?\s*[=:]\s*["']?|(?:-{1,2}(?:token|secret|password|key|auth)[= ]))([^\s"',;]+)`)
	// escape is a terminal escape sequence (CSI, OSC, or a two-byte ESC
	// sequence).
	escape = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])`)
)

// Line makes one line safe to show: terminal escape sequences and
// control characters (tab kept) are dropped, every secret-looking value
// is masked (its key kept).
func Line(line string) string {
	line = escape.ReplaceAllString(line, "")
	line = strings.Map(func(r rune) rune {
		if r != '\t' && (unicode.IsControl(r) || r == unicode.ReplacementChar) {
			return -1
		}
		return r
	}, line)
	return pattern.ReplaceAllString(line, "$1***")
}

// Carries reports whether text holds a secret-looking value (the same
// pattern Line masks).
func Carries(text string) bool { return pattern.MatchString(text) }
