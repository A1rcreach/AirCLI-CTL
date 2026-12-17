// Package validate holds pure input validation rules shared by the domain.
package validate

import (
	"fmt"
	"net"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

var (
	userRe        = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	serviceRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	unitRe        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,250}\.service$`)
	pkgRe         = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,127}$`)
	fpRe          = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
	containerRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	containerIDRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	labelRe       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._@:+-]{0,63}$`)
)

// Error is a validation failure of kind fault.Invalid (fault.SafetyCheck when
// Unsafe: the input is well-formed but would leak or
// weaken something, e.g. a secret in a plain field).
type Error struct {
	Msg    string
	Unsafe bool
}

func (e *Error) Error() string { return e.Msg }

// Is reports the error kind: fault.SafetyCheck when Unsafe, else fault.Invalid.
func (e *Error) Is(target error) bool {
	return target == fault.SafetyCheck && e.Unsafe || target == fault.Invalid && !e.Unsafe
}

// Invalid is a validation failure of kind fault.Invalid.
func Invalid(format string, a ...any) error { return &Error{Msg: fmt.Sprintf(format, a...)} }

// Unsafe is a validation failure of kind fault.SafetyCheck: the input is
// well-formed but would leak or weaken something.
func Unsafe(format string, a ...any) error {
	return &Error{Msg: fmt.Sprintf(format, a...), Unsafe: true}
}

// UserName validates a POSIX account or group name.
func UserName(s, what string) error {
	if !userRe.MatchString(s) {
		return Invalid("invalid %s %q", what, s)
	}
	return nil
}

// ServiceName validates an airctl service name.
func ServiceName(s string) error {
	if !serviceRe.MatchString(s) {
		return Invalid("invalid service name %q (lowercase letters, digits, '-')", s)
	}
	return nil
}

// UnitName validates a systemd service unit name.
func UnitName(s string) error {
	if !unitRe.MatchString(s) || strings.Contains(s, "..") {
		return Invalid("invalid unit name %q", s)
	}
	return nil
}

// SocketUnitName validates a systemd socket unit name.
func SocketUnitName(s string) error {
	if !strings.HasSuffix(s, ".socket") || UnitName(strings.TrimSuffix(s, ".socket")+".service") != nil {
		return Invalid("invalid socket unit name %q", s)
	}
	return nil
}

// ComposeProject checks a compose project name (lowercase letters,
// digits, '-' and '_', starting with a letter or digit; at most 63).
func ComposeProject(s string) error {
	if !composeProject.MatchString(s) {
		return fault.New(fault.Invalid, "invalid compose project name %q (lowercase letters, digits, '-', '_')", s)
	}
	return nil
}

var composeProject = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// ContainerName validates a Docker container name.
func ContainerName(s string) error {
	if !containerRe.MatchString(s) {
		return Invalid("invalid container name %q", s)
	}
	return nil
}

// EngineObjectName validates the name of a Docker network, volume or
// network alias (what names it), which follows a container name's rules.
func EngineObjectName(what, s string) error {
	if !containerRe.MatchString(s) {
		return Invalid("invalid %s name %q", what, s)
	}
	return nil
}

// ContainerID validates a full Docker container ID (64 hex digits).
func ContainerID(s string) error {
	if !containerIDRe.MatchString(s) {
		return Invalid("invalid container ID %q (64 hex digits)", s)
	}
	return nil
}

// kubeNameRe is a Kubernetes object name: a DNS subdomain (RFC 1123:
// lowercase labels joined by dots, at most 253 characters).
var kubeNameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// KubeName validates a Kubernetes namespace or object name.
func KubeName(s, what string) error {
	if len(s) > 253 || !kubeNameRe.MatchString(s) {
		return Invalid("invalid %s %q", what, s)
	}
	return nil
}

var uidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// KubeKind validates a Kubernetes workload kind airctl maps to a
// service.
func KubeKind(s string) error {
	switch s {
	case "deployment", "statefulset", "daemonset":
		return nil
	}
	return Invalid("workload kind %q is not deployment, statefulset or daemonset", s)
}

// UID validates a Kubernetes object UID (a UUID in lowercase hex).
func UID(s string) error {
	if !uidRe.MatchString(s) {
		return Invalid("invalid object UID %q", s)
	}
	return nil
}

// imageRe is a Docker image reference: [registry/]repository[:tag][@digest]
// (lowercase repository components; a tag or digest of the engine's
// characters).
var imageRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*(:[0-9]+)?(/[a-z0-9][a-z0-9._-]*)*(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(@sha256:[0-9a-f]{64})?$`)

// ImageRef validates a Docker image reference or a full image ID
// (sha256:<64 hex>).
func ImageRef(s string) error {
	if len(s) > 255 || strings.Contains(s, "..") || !imageRe.MatchString(s) && !imageIDRe.MatchString(s) {
		return Invalid("invalid image reference %q", s)
	}
	return nil
}

var imageIDRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Package validates a Debian package name.
func Package(s string) error {
	if !pkgRe.MatchString(s) {
		return Invalid("invalid package name %q", s)
	}
	return nil
}

// Fingerprint validates an OpenSSH SHA256 fingerprint.
func Fingerprint(s string) error {
	if !fpRe.MatchString(s) {
		return Invalid("invalid fingerprint %q", s)
	}
	return nil
}

// Label validates a short human label (key names etc.).
func Label(s, what string) error {
	if !labelRe.MatchString(s) {
		return Invalid("invalid %s %q", what, s)
	}
	return nil
}

// Text validates a single-line free text (1..max runes, no control chars).
func Text(s, what string, max int) error {
	t := strings.TrimSpace(s)
	if t == "" || len([]rune(t)) > max {
		return Invalid("%s must be 1..%d characters", what, max)
	}
	return NoControl(s, what)
}

// NoControl rejects control characters.
func NoControl(s, what string) error {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return Invalid("%s contains control characters", what)
		}
	}
	return nil
}

// RelPath validates a relative path inside a service directory: no absolute
// path, no "..", no empty or "." components (unless allowDot and s == ".").
func RelPath(s string, allowDot bool) error {
	if s == "." && allowDot {
		return nil
	}
	if s == "" || strings.HasPrefix(s, "/") || len(s) > 255 {
		return Invalid("invalid relative path %q", s)
	}
	if err := NoControl(s, "path"); err != nil {
		return err
	}
	if path.Clean(s) != s {
		return Invalid("path %q is not normalized", s)
	}
	for _, c := range strings.Split(s, "/") {
		if c == "" || c == "." || c == ".." {
			return Invalid("invalid path component in %q", s)
		}
	}
	return nil
}

// AbsPath validates a normalized absolute path.
func AbsPath(s string) error {
	if !strings.HasPrefix(s, "/") || path.Clean(s) != s || len(s) > 1024 {
		return Invalid("invalid absolute path %q", s)
	}
	return NoControl(s, "path")
}

// Within reports whether p equals base or lies under it, lexically
// (both are cleaned first; "/" contains every absolute path). It is the
// one "is this path under that directory" test of the code base.
func Within(base, p string) bool {
	p, base = path.Clean(p), path.Clean(base)
	return p == base || base == "/" || strings.HasPrefix(p, base+"/")
}

// Version validates a release version ("1.2.3", "1.2.3-rc1", "dev").
func Version(s string) error {
	if s == "" || len(s) > 64 {
		return Invalid("invalid version %q", s)
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '+') {
			return Invalid("invalid version %q", s)
		}
	}
	if s[0] == '.' || s[0] == '-' {
		return Invalid("invalid version %q", s)
	}
	return nil
}

// HostPort accepts a TCP listen address host:port (an IP literal or a
// name, a port 1-65535).
func HostPort(s string) error {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return Invalid("%q: want host:port", s)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || host == "" || strings.ContainsAny(host, " \t\n/") {
		return Invalid("%q: want host:port (port 1-65535)", s)
	}
	return nil
}

// ListenAddr checks a listening address: host:port, or :port for every
// address of the machine (port 1-65535).
func ListenAddr(s string) error {
	if strings.HasPrefix(s, ":") {
		n, err := strconv.Atoi(s[1:])
		if err != nil || n < 1 || n > 65535 || s[1:] != strconv.Itoa(n) {
			return Invalid("%q: want host:port or :port (port 1-65535)", s)
		}
		return nil
	}
	if err := HostPort(s); err != nil {
		return Invalid("%q: want host:port or :port (port 1-65535)", s)
	}
	return nil
}

// IP checks an IPv4 or IPv6 address.
func IP(s, what string) error {
	if net.ParseIP(s) == nil {
		return Invalid("invalid %s %q", what, s)
	}
	return nil
}

// ServiceHome validates the name of a service root (spec home): the same
// shape as a service name.
func ServiceHome(s string) error {
	if !serviceRe.MatchString(s) {
		return Invalid("invalid service root %q (lowercase letters, digits, '-')", s)
	}
	return nil
}

// MaxGroupDepth is the most group levels a service root's pattern has.
const MaxGroupDepth = 2

// ServiceGroup validates a service group: one or two segments joined by
// '/', each shaped like a service name.
func ServiceGroup(s string) error {
	parts := strings.Split(s, "/")
	if s == "" || len(parts) > MaxGroupDepth {
		return Invalid("invalid service group %q (one or two segments joined by '/')", s)
	}
	for _, p := range parts {
		if !serviceRe.MatchString(p) {
			return Invalid("invalid service group %q (lowercase letters, digits, '-' per segment)", s)
		}
	}
	return nil
}

// GroupDepth is the number of segments of a group ("" = 0).
func GroupDepth(g string) int {
	if g == "" {
		return 0
	}
	return strings.Count(g, "/") + 1
}
