// Package redact recognizes and masks secret-looking values in free text
// (log lines, notification titles and bodies, notes).
package redact

import "regexp"

var pattern = regexp.MustCompile(`(?i)((?:token|secret|passw(?:or)?d?|apikey|api_key|auth|credential)[A-Za-z_]*["']?\s*[=:]\s*["']?|(?:-{1,2}(?:token|secret|password|key|auth)[= ]))([^\s"',;]+)`)

// Line masks every secret-looking value in a line.
func Line(line string) string { return pattern.ReplaceAllString(line, "1***") }

// Carries reports whether text holds a secret-looking value (the same
// pattern Line masks).
func Carries(text string) bool { return pattern.MatchString(text) }
