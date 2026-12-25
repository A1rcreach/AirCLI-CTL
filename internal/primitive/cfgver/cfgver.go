// Package cfgver provides pure, deterministic primitives for immutable
// configuration version history, dry-run diff plans, plaintext secret/env
// sanitization, backend-authoritative risk scoring, bounded pagination,
// and optimistic-lock checks across the service (compose, systemd_unit)
// and gateway configuration domains.
package cfgver

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/redact"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

// Domain identifies a configuration versioning domain. Unknown domains are
// denied by default.
type Domain string

const (
	DomainCompose     Domain = "compose"
	DomainSystemdUnit Domain = "systemd_unit"
	DomainGateway     Domain = "gateway"
)

// RiskLevel is the backend-authoritative risk classification of a diff plan.
type RiskLevel string

const (
	RiskLow      RiskLevel = "low"
	RiskMedium   RiskLevel = "medium"
	RiskHigh     RiskLevel = "high"
	RiskCritical RiskLevel = "critical"
)

// Severity is the severity of a validation issue on a diff plan.
type Severity string

const (
	SeverityInfo  Severity = "info"
	SeverityWarn  Severity = "warn"
	SeverityError Severity = "error"
)

// Bounded limits shared across storage, diffing, and API pagination.
const (
	DefaultLimit   = 50
	MaxLimit       = 200
	MaxConfigBytes = 1 << 20 // 1 MiB
	MaxDiffLines   = 4000
	RedactedValue  = "<redacted>"
)

// ValidDomain reports whether d is one of the allowed configuration domains.
func ValidDomain(d Domain) bool {
	switch d {
	case DomainCompose, DomainSystemdUnit, DomainGateway:
		return true
	default:
		return false
	}
}

// ParseDomain parses a domain name, denying unknown or excluded domains.
func ParseDomain(s string) (Domain, bool) {
	d := Domain(s)
	if !ValidDomain(d) {
		return "", false
	}
	return d, true
}

// ClampLimit bounds a history query page size into [1, MaxLimit].
func ClampLimit(limit int) int {
	if limit <= 0 {
		return DefaultLimit
	}
	if limit > MaxLimit {
		return MaxLimit
	}
	return limit
}

// ValidateText checks UTF-8 validity and the bounded size limit.
func ValidateText(text string, allowEmpty bool) error {
	if !allowEmpty && len(text) == 0 {
		return fmt.Errorf("configuration text must not be empty")
	}
	if len(text) > MaxConfigBytes {
		return fmt.Errorf("configuration text exceeds %d bytes", MaxConfigBytes)
	}
	if !utf8.ValidString(text) {
		return fmt.Errorf("configuration text must be valid UTF-8")
	}
	return nil
}

// Digest computes the lowercase hex SHA-256 of canonicalized/sanitized text.
func Digest(text string) string {
	return sha256hex.Sum([]byte(text))
}

// LockMismatch describes an optimistic-lock conflict when applying a change.
type LockMismatch struct {
	CurrentRevision  int
	ExpectedRevision int
	CurrentSHA256    string
	ExpectedSHA256   string
}

func (m *LockMismatch) Error() string {
	if m.ExpectedRevision >= 0 && m.CurrentRevision != m.ExpectedRevision {
		return fmt.Sprintf("stale revision: current is %d, expected %d", m.CurrentRevision, m.ExpectedRevision)
	}
	return "stale digest: current sha256 does not match expected"
}

// CheckLock verifies optimistic-lock preconditions. Passing expectRev < 0 skips
// revision matching; passing expectSHA == "" skips digest matching. When both
// are supplied, both must match.
func CheckLock(currentRev int, currentSHA string, expectRev int, expectSHA string) *LockMismatch {
	if expectRev >= 0 && currentRev != expectRev {
		return &LockMismatch{
			CurrentRevision:  currentRev,
			ExpectedRevision: expectRev,
			CurrentSHA256:    currentSHA,
			ExpectedSHA256:   expectSHA,
		}
	}
	if expectSHA != "" && currentSHA != expectSHA {
		return &LockMismatch{
			CurrentRevision:  currentRev,
			ExpectedRevision: expectRev,
			CurrentSHA256:    currentSHA,
			ExpectedSHA256:   expectSHA,
		}
	}
	return nil
}

// Issue is one structured validation or safety observation on a diff plan.
type Issue struct {
	Severity Severity
	Code     string
	Message  string
}

// Sanitize normalizes line endings and strips plaintext environment values and
// secret-looking tokens so they are never persisted in version history or diff
// snapshots. Returns the sanitized text and the count of modified lines.
func Sanitize(domain Domain, text string) (string, int) {
	if !ValidDomain(domain) {
		return "", 0
	}
	norm := strings.ReplaceAll(text, "\r\n", "\n")
	norm = strings.ReplaceAll(norm, "\r", "\n")
	if norm == "" {
		return "", 0
	}
	hasTrailingNL := strings.HasSuffix(norm, "\n")
	rawLines := strings.Split(strings.TrimSuffix(norm, "\n"), "\n")
	out := make([]string, len(rawLines))
	redacted := 0

	switch domain {
	case DomainSystemdUnit:
		for i, line := range rawLines {
			clean, changed := sanitizeSystemdLine(line)
			out[i] = clean
			if changed {
				redacted++
			}
		}
	case DomainCompose:
		inEnvBlock := false
		envIndent := -1
		for i, line := range rawLines {
			trimmed := strings.TrimSpace(line)
			indent := leadingSpaces(line)
			if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
				if inEnvBlock && indent <= envIndent {
					inEnvBlock = false
					envIndent = -1
				}
				if isYAMLKey(trimmed, "environment") {
					inEnvBlock = true
					envIndent = indent
					if after := strings.TrimSpace(trimmed[len("environment:"):]); after != "" && !strings.HasPrefix(after, "#") {
						out[i] = line[:indent] + "environment: " + RedactedValue
						redacted++
						inEnvBlock = false
						envIndent = -1
						continue
					}
				}
			}
			clean := line
			changed := false
			if inEnvBlock && indent > envIndent && trimmed != "" && !strings.HasPrefix(trimmed, "#") {
				clean, changed = sanitizeComposeEnvLine(line)
			}
			if !changed && redact.Carries(clean) {
				masked := redact.Line(clean)
				if masked != clean {
					clean = masked
					changed = true
				}
			}
			out[i] = clean
			if changed {
				redacted++
			}
		}
	case DomainGateway:
		for i, line := range rawLines {
			clean := line
			changed := false
			if redact.Carries(line) {
				masked := redact.Line(line)
				if masked != line {
					clean = masked
					changed = true
				}
			}
			out[i] = clean
			if changed {
				redacted++
			}
		}
	}

	joined := strings.Join(out, "\n")
	if hasTrailingNL {
		joined += "\n"
	}
	return joined, redacted
}

func sanitizeSystemdLine(line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
		return line, false
	}
	eq := strings.IndexByte(line, '=')
	if eq < 0 {
		return line, false
	}
	key := strings.TrimSpace(line[:eq])
	val := line[eq+1:]
	if strings.EqualFold(key, "Environment") {
		if strings.TrimSpace(val) == "" {
			return line, false
		}
		prefix := line[:eq+1]
		return prefix + sanitizeSystemdEnvValue(val), true
	}
	if strings.EqualFold(key, "LoadCredentialEncrypted") {
		return line, false
	}
	if redact.Carries(line) {
		masked := redact.Line(line)
		return masked, masked != line
	}
	return line, false
}

func sanitizeSystemdEnvValue(val string) string {
	trimmed := strings.TrimSpace(val)
	quoted := len(trimmed) >= 2 && trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"'
	inner := trimmed
	if quoted {
		inner = trimmed[1 : len(trimmed)-1]
	}
	if eq := strings.IndexByte(inner, '='); eq > 0 {
		k := inner[:eq]
		if quoted {
			return fmt.Sprintf("%q", k+"="+RedactedValue)
		}
		return k + "=" + RedactedValue
	}
	if quoted {
		return fmt.Sprintf("%q", RedactedValue)
	}
	return RedactedValue
}

func sanitizeComposeEnvLine(line string) (string, bool) {
	indent := leadingSpaces(line)
	rest := line[indent:]
	if strings.HasPrefix(rest, "- ") || strings.HasPrefix(rest, "-\t") {
		item := strings.TrimSpace(rest[1:])
		if eq := strings.IndexByte(item, '='); eq > 0 {
			quote := byte(0)
			if item[0] == '"' || item[0] == '\'' {
				quote = item[0]
				item = item[1:]
				eq = strings.IndexByte(item, '=')
			}
			if eq > 0 {
				key := item[:eq]
				if quote != 0 {
					return fmt.Sprintf("%s- %c%s=%s%c", line[:indent], quote, key, RedactedValue, quote), true
				}
				return fmt.Sprintf("%s- %s=%s", line[:indent], key, RedactedValue), true
			}
		}
		return line, false
	}
	if colon := strings.IndexByte(rest, ':'); colon > 0 {
		key := strings.TrimSpace(rest[:colon])
		val := strings.TrimSpace(rest[colon+1:])
		if val == "" {
			return line, false
		}
		return fmt.Sprintf("%s%s: %s", line[:indent], key, RedactedValue), true
	}
	return line, false
}

func leadingSpaces(s string) int {
	n := 0
	for n < len(s) && (s[n] == ' ' || s[n] == '\t') {
		n++
	}
	return n
}

func isYAMLKey(trimmed, key string) bool {
	return strings.HasPrefix(trimmed, key+":") &&
		(len(trimmed) == len(key)+1 || trimmed[len(key)+1] == ' ' || trimmed[len(key)+1] == '\t')
}

// AssessRisk computes the backend-authoritative risk level for a proposed
// configuration change based on domain, changed lines, and validation issues.
func AssessRisk(domain Domain, before, after string, d DiffResult, issues []Issue) RiskLevel {
	for _, iss := range issues {
		if iss.Severity == SeverityError {
			return RiskCritical
		}
	}
	if !d.Changed {
		return RiskLow
	}

	risk := RiskMedium
	promote := func(r RiskLevel) {
		if riskRank(r) > riskRank(risk) {
			risk = r
		}
	}

	switch domain {
	case DomainCompose:
		for _, h := range d.Hunks {
			for _, ln := range h.Lines {
				if ln.Kind == "context" {
					continue
				}
				low := strings.ToLower(strings.TrimSpace(ln.Text))
				switch {
				case strings.Contains(low, "privileged: true"),
					strings.Contains(low, "network_mode: host"),
					strings.Contains(low, "pid: host"),
					strings.Contains(low, "/var/run/docker.sock"),
					strings.Contains(low, ":/etc"),
					strings.Contains(low, " /:/"):
					promote(RiskCritical)
				case strings.HasPrefix(low, "image:"),
					strings.HasPrefix(low, "ports:"),
					strings.HasPrefix(low, "volumes:"),
					strings.HasPrefix(low, "command:"),
					strings.HasPrefix(low, "entrypoint:"):
					promote(RiskHigh)
				}
			}
		}
	case DomainSystemdUnit:
		for _, h := range d.Hunks {
			for _, ln := range h.Lines {
				if ln.Kind == "context" {
					continue
				}
				t := strings.TrimSpace(ln.Text)
				switch {
				case strings.EqualFold(t, "User=root"),
					strings.EqualFold(t, "NoNewPrivileges=no"),
					strings.HasPrefix(t, "ProtectSystem=no"):
					promote(RiskCritical)
				case strings.HasPrefix(t, "ExecStart="),
					strings.HasPrefix(t, "User="),
					strings.HasPrefix(t, "Group="),
					strings.HasPrefix(t, "CapabilityBoundingSet="),
					strings.HasPrefix(t, "ReadWritePaths="),
					strings.HasPrefix(t, "LoadCredentialEncrypted="):
					promote(RiskHigh)
				}
			}
		}
	case DomainGateway:
		if strings.TrimSpace(after) == "[]" {
			promote(RiskCritical)
		}
		for _, h := range d.Hunks {
			for _, ln := range h.Lines {
				if ln.Kind == "context" {
					continue
				}
				low := strings.ToLower(ln.Text)
				if strings.Contains(low, "\"console\"") {
					promote(RiskCritical)
				} else if strings.Contains(low, "\"hosts\"") ||
					strings.Contains(low, "\"cert\"") ||
					strings.Contains(low, "\"upstream\"") ||
					strings.Contains(low, "\"routes\"") {
					promote(RiskHigh)
				}
			}
		}
	}

	return risk
}

func riskRank(r RiskLevel) int {
	switch r {
	case RiskLow:
		return 0
	case RiskMedium:
		return 1
	case RiskHigh:
		return 2
	case RiskCritical:
		return 3
	default:
		return 3
	}
}
