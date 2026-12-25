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
	attrKeyRe     = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
)

// AttrKey reports whether s is a valid custom identity/resource attribute key.
func AttrKey(s string) bool { return attrKeyRe.MatchString(s) }

// UserName validates a POSIX account or group name.
func UserName(s, what string) error {
	if !userRe.MatchString(s) {
		return fault.User(fault.Invalid, "err.detail.host.invalid_user_name", map[string]string{"what": what, "name": s}, "invalid %s %q", what, s)
	}
	return nil
}

// ServiceName validates an airctl service name.
func ServiceName(s string) error {
	if !serviceRe.MatchString(s) {
		return fault.User(fault.Invalid, "err.detail.host.invalid_service_name", map[string]string{"name": s}, "invalid service name %q (lowercase letters, digits, '-')", s)
	}
	return nil
}

// UnitName validates a systemd service unit name.
func UnitName(s string) error {
	if !unitRe.MatchString(s) || strings.Contains(s, "..") {
		return fault.User(fault.Invalid, "err.detail.host.invalid_unit_name", map[string]string{"name": s}, "invalid unit name %q", s)
	}
	return nil
}

// SocketUnitName validates a systemd socket unit name.
func SocketUnitName(s string) error {
	if !strings.HasSuffix(s, ".socket") || UnitName(strings.TrimSuffix(s, ".socket")+".service") != nil {
		return fault.User(fault.Invalid, "err.detail.host.invalid_socket_unit_name", map[string]string{"name": s}, "invalid socket unit name %q", s)
	}
	return nil
}

// ComposeProject checks a compose project name (lowercase letters,
// digits, '-' and '_', starting with a letter or digit; at most 63).
func ComposeProject(s string) error {
	if !composeProject.MatchString(s) {
		return fault.User(fault.Invalid, "err.detail.host.invalid_compose_project_name_lowercase_l", map[string]string{"name": fmt.Sprint(s)}, "invalid compose project name %q (lowercase letters, digits, '-', '_')", s)
	}
	return nil
}

var composeProject = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// ContainerName validates a Docker container name.
func ContainerName(s string) error {
	if !containerRe.MatchString(s) {
		return fault.User(fault.Invalid, "err.detail.host.invalid_container_name", map[string]string{"name": s}, "invalid container name %q", s)
	}
	return nil
}

// EngineObjectName validates the name of a Docker network, volume or
// network alias (what names it), which follows a container name's rules.
func EngineObjectName(what, s string) error {
	if !containerRe.MatchString(s) {
		return fault.User(fault.Invalid, "err.detail.host.invalid_engine_object_name", map[string]string{"what": what, "name": s}, "invalid %s name %q", what, s)
	}
	return nil
}

// ContainerID validates a full Docker container ID (64 hex digits).
func ContainerID(s string) error {
	if !containerIDRe.MatchString(s) {
		return fault.User(fault.Invalid, "err.detail.host.invalid_container_id", map[string]string{"id": s}, "invalid container ID %q (64 hex digits)", s)
	}
	return nil
}

// kubeNameRe is a Kubernetes object name: a DNS subdomain (RFC 1123:
// lowercase labels joined by dots, at most 253 characters).
var kubeNameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// KubeName validates a Kubernetes namespace or object name.
func KubeName(s, what string) error {
	if len(s) > 253 || !kubeNameRe.MatchString(s) {
		return fault.User(fault.Invalid, "err.detail.host.invalid_kube_name", map[string]string{"what": what, "name": s}, "invalid %s %q", what, s)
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
	return fault.User(fault.Invalid, "err.detail.host.invalid_workload_kind", map[string]string{"kind": s}, "workload kind %q is not deployment, statefulset or daemonset", s)
}

// UID validates a Kubernetes object UID (a UUID in lowercase hex).
func UID(s string) error {
	if !uidRe.MatchString(s) {
		return fault.User(fault.Invalid, "err.detail.host.invalid_object_uid", map[string]string{"uid": s}, "invalid object UID %q", s)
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
		return fault.User(fault.Invalid, "err.detail.host.invalid_image_ref", map[string]string{"ref": s}, "invalid image reference %q", s)
	}
	return nil
}

var imageIDRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Package validates a Debian package name.
func Package(s string) error {
	if !pkgRe.MatchString(s) {
		return fault.User(fault.Invalid, "err.detail.host.invalid_package_name", map[string]string{"name": s}, "invalid package name %q", s)
	}
	return nil
}

// Fingerprint validates an OpenSSH SHA256 fingerprint.
func Fingerprint(s string) error {
	if !fpRe.MatchString(s) {
		return fault.User(fault.Invalid, "err.detail.host.invalid_fingerprint", map[string]string{"fingerprint": s}, "invalid fingerprint %q", s)
	}
	return nil
}

// Label validates a short human label (key names etc.).
func Label(s, what string) error {
	if !labelRe.MatchString(s) {
		return fault.User(fault.Invalid, "err.detail.host.invalid_label", map[string]string{"what": what, "name": s}, "invalid %s %q", what, s)
	}
	return nil
}

// Text validates a single-line free text (1..max runes, no control chars).
func Text(s, what string, max int) error {
	t := strings.TrimSpace(s)
	if t == "" || len([]rune(t)) > max {
		return fault.User(fault.Invalid, "err.detail.host.text_length", map[string]string{"what": what, "max": fmt.Sprint(max)}, "%s must be 1..%d characters", what, max)
	}
	return NoControl(s, what)
}

// NoControl rejects control characters.
func NoControl(s, what string) error {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return fault.User(fault.Invalid, "err.detail.host.text_control", map[string]string{"what": what}, "%s contains control characters", what)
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
		return fault.User(fault.Invalid, "err.detail.host.invalid_relative_path", map[string]string{"path": s}, "invalid relative path %q", s)
	}
	if err := NoControl(s, "path"); err != nil {
		return err
	}
	if path.Clean(s) != s {
		return fault.User(fault.Invalid, "err.detail.host.path_not_normalized", map[string]string{"path": s}, "path %q is not normalized", s)
	}
	for _, c := range strings.Split(s, "/") {
		if c == "" || c == "." || c == ".." {
			return fault.User(fault.Invalid, "err.detail.host.invalid_path_component", map[string]string{"path": s}, "invalid path component in %q", s)
		}
	}
	return nil
}

// AbsPath validates a normalized absolute path.
func AbsPath(s string) error {
	if !strings.HasPrefix(s, "/") || path.Clean(s) != s || len(s) > 1024 {
		return fault.User(fault.Invalid, "err.detail.host.invalid_absolute_path", map[string]string{"path": s}, "invalid absolute path %q", s)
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
		return fault.User(fault.Invalid, "err.detail.host.invalid_version", map[string]string{"version": s}, "invalid version %q", s)
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '+') {
			return fault.User(fault.Invalid, "err.detail.host.invalid_version", map[string]string{"version": s}, "invalid version %q", s)
		}
	}
	if s[0] == '.' || s[0] == '-' {
		return fault.User(fault.Invalid, "err.detail.host.invalid_version", map[string]string{"version": s}, "invalid version %q", s)
	}
	return nil
}

// HostPort accepts a TCP listen address host:port (an IP literal or a
// name, a port 1-65535).
func HostPort(s string) error {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return fault.User(fault.Invalid, "err.detail.host.want_host_port", map[string]string{"addr": s}, "%q: want host:port", s)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || host == "" || strings.ContainsAny(host, " \t\n/") {
		return fault.User(fault.Invalid, "err.detail.host.want_host_port_range", map[string]string{"addr": s}, "%q: want host:port (port 1-65535)", s)
	}
	return nil
}

// ListenAddr checks a listening address: host:port, or :port for every
// address of the machine (port 1-65535).
func ListenAddr(s string) error {
	if strings.HasPrefix(s, ":") {
		n, err := strconv.Atoi(s[1:])
		if err != nil || n < 1 || n > 65535 || s[1:] != strconv.Itoa(n) {
			return fault.User(fault.Invalid, "err.detail.host.want_listen_addr", map[string]string{"addr": s}, "%q: want host:port or :port (port 1-65535)", s)
		}
		return nil
	}
	if err := HostPort(s); err != nil {
		return fault.User(fault.Invalid, "err.detail.host.want_listen_addr", map[string]string{"addr": s}, "%q: want host:port or :port (port 1-65535)", s)
	}
	return nil
}

// IP checks an IPv4 or IPv6 address.
func IP(s, what string) error {
	if net.ParseIP(s) == nil {
		return fault.User(fault.Invalid, "err.detail.host.invalid_ip", map[string]string{"what": what, "addr": s}, "invalid %s %q", what, s)
	}
	return nil
}

// ServiceHome validates the name of a service root (spec home): the same
// shape as a service name.
func ServiceHome(s string) error {
	if !serviceRe.MatchString(s) {
		return fault.User(fault.Invalid, "err.detail.host.invalid_service_root", map[string]string{"name": s}, "invalid service root %q (lowercase letters, digits, '-')", s)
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
		return fault.User(fault.Invalid, "err.detail.host.invalid_service_group", map[string]string{"name": s}, "invalid service group %q (one or two segments joined by '/')", s)
	}
	for _, p := range parts {
		if !serviceRe.MatchString(p) {
			return fault.User(fault.Invalid, "err.detail.host.invalid_service_group_segment", map[string]string{"name": s}, "invalid service group %q (lowercase letters, digits, '-' per segment)", s)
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
