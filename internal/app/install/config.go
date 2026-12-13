package install

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"path"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// ConfigPath is the daemon configuration (root:root, sealed).
const ConfigPath = "/etc/airctl/config.json"

// Config is the daemon configuration.
type Config struct {
	Root       string `json:"root"`
	OpsUser    string `json:"ops_user"`
	OpsGroup   string `json:"ops_group"`
	Bus        string `json:"bus,omitempty"` // D-Bus address; "" = system bus
	UnitDir    string `json:"unit_dir"`
	SshdConfig string `json:"sshd_config_dir"`
	SshdBinary string `json:"sshd"`
	SshUnit    string `json:"ssh_unit"`
	AptGet     string `json:"apt_get"`
	Socket     string `json:"socket"`
	// Log configures the daemon's structured log (JSON on stderr, which
	// journald stores with the unit's fields).
	Log LogConfig `json:"log"`
	// Web enables the web console: the CTL service may present delegation
	// tokens (absent: no connection may act for another user).
	Web *WebConfig `json:"web,omitempty"`
	// RemoteCLI is the remote CLI entry's credential, which the daemon
	// keeps and rotates (absent: no remote CLI entry). The entry itself
	// (listener, sessions) is the CTL service's.
	RemoteCLI *RemoteCLIConfig `json:"remote_cli,omitempty"`
	// Gateway configures the gateway unit the daemon installs (absent:
	// gateway.install is unsupported).
	Gateway *GatewayConfig `json:"gateway,omitempty"`
	// Placement configures system.cert.place (absent: unsupported).
	Placement *PlacementConfig `json:"placement,omitempty"`
	// PrivilegedServices names the registered services that may run as
	// root: registered as root:root and with User=root/Group=root in their
	// drop-in. Nothing else of the floor changes for them; the file is
	// root's alone (LoadConfig).
	PrivilegedServices []string `json:"privileged_services,omitempty"`
}

// RemoteCLIConfig is the remote CLI section of the daemon, by trust:
// shared_secret, the link key file admitting the CTL service's remote CLI
// entry (root:<CTL service group>, at most 0640, like the CTL link's key;
// the remote user keeps a copy of their own, mode 0600); mutual_tls, the
// entry's server bundle the link CA issues (certificate named
// api.RemoteServerName, its key, the CA certificate; root:<CTL service
// group> 0640), while remote hosts present certificates the link CA
// signed (cert.remote.issue). The daemon rotates it and reports its
// versions (system.link.* with link "remote").
type RemoteCLIConfig struct {
	Trust    string `json:"trust"`
	KeyFile  string `json:"key_file,omitempty"`
	CertFile string `json:"cert_file,omitempty"`
}

// GatewayConfig is the gateway section: the unit the daemon renders and
// installs. The daemon does not know the program's configuration format
// or management interface (the CTL service's gateway adapter does):
// Config is the file the program starts from, which gateway.base writes
// with the content the CTL service rendered (its directory must belong
// to the gateway account).
type GatewayConfig struct {
	Config string `json:"config"`
	// Unit is the gateway's systemd unit, a unit of the daemon's own kind
	// (gateway.install writes its base unit and drop-in; state.host
	// reports it); default DefaultGatewayUnit.
	Unit string `json:"unit"`
	// Program is the gateway program the base unit runs (ExecStart=): its
	// whole chain must be root's (CheckGatewayProgram, when the daemon
	// starts and before every base unit write); default
	// required.
	Program string `json:"program"`
	// Args are the program's arguments in ExecStart= (none by default).
	Args []string `json:"args,omitempty"`
	// RuntimeDir is the directory /run/<runtime_dir> the base unit makes
	// (RuntimeDirectory=, 0750, removed when the gateway stops); required.
	RuntimeDir string `json:"runtime_dir"`
	// User is the account the gateway runs as: an existing non-root system
	// account, neither ops nor the account of a registered service
	// (checked by gateway.install); required.
	User string `json:"user"`
	// Group is the group the gateway's drop-in runs it with; its members
	// (the CTL service's account, made one by gateway.install) reach the
	// management socket; default DefaultGatewayGroup.
	Group string `json:"group"`
}

// Spec is the gateway as the daemon runs it.
func (g *GatewayConfig) Spec() machine.Gateway {
	return machine.Gateway{Unit: g.Unit, Program: g.Program, Args: g.Args, Config: g.Config, RuntimeDir: g.RuntimeDir, User: g.User, Group: g.Group}
}

// PlacementConfig is the placement section (system.cert.place): Root is
// the one directory certificates are placed under, /run/<dir>/<name>
// (tmpfs; its parent is not the daemon's to make), and User the account
// the placed files belong to (the directory 0700, the files 0600).
type PlacementConfig struct {
	Root string `json:"root"`
	User string `json:"user"`
}

// WebConfig is the web section: the CTL service's account, the session
// lifetime and the read-only switch. Every field but ctl_unit (default
// DefaultCTLUnit) is required when the section is present. Any enabled account of the account store with a
// password may sign in on the web; root is not an account.
type WebConfig struct {
	// DelegateUser is the account the CTL service runs as: the daemon
	// takes its link connections as the CTL service (the session
	// lifetime, the web's read-only mode and the OIDC issuer are the CTL
	// service's own configuration).
	DelegateUser string `json:"delegate_user"`
	// Link is how the CTL service reaches the daemon.
	Link LinkConfig `json:"link"`
	// CTLUnit is the systemd unit the CTL service runs as (system ctl
	// restart restarts it); default DefaultCTLUnit.
	CTLUnit string `json:"ctl_unit"`
}

// Link modes and trust strategies.
const (
	// LinkUnix (default): the CTL service dials api.sock; SO_PEERCRED
	// identifies its account.
	LinkUnix = "unix"
	// LinkTCP (alternative): the daemon also listens on loopback TCP and
	// admits a connection only with the mutual link credential.
	LinkTCP = "tcp"
	// TrustSharedSecret: the CTL service presents a shared secret in its
	// first frame (systemd credential from a secret:// reference).
	TrustSharedSecret = "shared_secret"
	// TrustMutualTLS: the daemon's link CA issues the CTL service a client
	// certificate (the bundle at cert_file) and admits by the TLS
	// handshake; the listener may be on any address.
	TrustMutualTLS = "mutual_tls"
)

// LinkConfig is the CTL service → daemon link. The mode has no default;
// tcp needs a trust strategy.
type LinkConfig struct {
	Mode    string `json:"mode"`
	Listen  string `json:"listen,omitempty"`
	Trust   string `json:"trust,omitempty"`
	KeyFile string `json:"key_file,omitempty"`
	// CertFile is where the link CA writes the CTL service's bundle
	// (mutual_tls; under /etc/airctl).
	CertFile string `json:"cert_file,omitempty"`
}

// LogConfig is the log section.
type LogConfig struct {
	// Level is debug, info, warn or error.
	Level string `json:"level"`
}

// LogLevels are the accepted log levels.
var LogLevels = map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError}

// The built-in units' default names (the daemon's own are fixed:
// SocketUnit, ServiceUnit).
const (
	DefaultCTLUnit     = "airctl.service"
	DefaultGatewayUnit = "airctl-gateway.service"
	// DefaultGatewayGroup is the gateway's group (gateway.group).
	DefaultGatewayGroup = "airctl-gateway"
)

// DefaultConfig is used by admin install for a fresh configuration.
func DefaultConfig() Config {
	return Config{Root: "/aircreach", OpsUser: "ops", OpsGroup: "ops", UnitDir: "/etc/systemd/system",
		SshdConfig: "/etc/ssh/sshd_config.d", SshdBinary: "/usr/sbin/sshd", SshUnit: "ssh.service",
		AptGet: "/usr/bin/apt-get", Socket: "/run/airctl/api.sock", Log: LogConfig{Level: "info"}}
}

// required are the fields a configuration file must set explicitly: a
// file that leaves one out refuses to start instead of silently running
// on a default root, account or socket.
var required = []string{"root", "ops_user", "ops_group", "unit_dir", "sshd_config_dir", "sshd", "ssh_unit", "apt_get", "socket"}

// Validate checks every field and reports all problems at once, each
// naming its field.
func (c Config) Validate() error {
	var errs []error
	bad := func(field string, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("field %q: %w", field, err))
		}
	}
	for field, p := range map[string]string{"root": c.Root, "unit_dir": c.UnitDir, "sshd_config_dir": c.SshdConfig,
		"sshd": c.SshdBinary, "apt_get": c.AptGet, "socket": c.Socket} {
		bad(field, validate.AbsPath(p))
	}
	bad("ops_user", validate.UserName(c.OpsUser, "ops_user"))
	bad("ops_group", validate.UserName(c.OpsGroup, "ops_group"))
	bad("ssh_unit", validate.UnitName(c.SshUnit))
	if w := c.Web; w != nil {
		bad("web.delegate_user", validate.UserName(w.DelegateUser, "web.delegate_user"))
		if w.DelegateUser == "root" || w.DelegateUser == c.OpsUser {
			bad("web.delegate_user", fmt.Errorf("the CTL service needs its own account (not root or the ops user)"))
		}
		bad("web.ctl_unit", validate.UnitName(w.CTLUnit))
		l := w.Link
		switch l.Mode {
		case LinkUnix:
			if l.Listen != "" || l.Trust != "" || l.KeyFile != "" || l.CertFile != "" {
				bad("web.link", fmt.Errorf("mode unix takes no listen, trust, key_file or cert_file"))
			}
		case LinkTCP:
			ap, err := netip.ParseAddrPort(l.Listen)
			if err != nil || ap.Port() == 0 {
				bad("web.link.listen", fmt.Errorf("want address:port"))
			}
			switch l.Trust {
			case TrustSharedSecret:
				if err == nil && !ap.Addr().IsLoopback() {
					bad("web.link.listen", fmt.Errorf("the shared secret is for a loopback address only (mutual_tls for others)"))
				}
				bad("web.link.key_file", validate.AbsPath(l.KeyFile))
				if l.CertFile != "" {
					bad("web.link.cert_file", fmt.Errorf("set only with mutual_tls"))
				}
			case TrustMutualTLS:
				bad("web.link.cert_file", validate.AbsPath(l.CertFile))
				if !validate.Within(EtcDir, l.CertFile) || l.CertFile == EtcDir {
					bad("web.link.cert_file", fmt.Errorf("want a file under %s", EtcDir))
				}
				if l.KeyFile != "" {
					bad("web.link.key_file", fmt.Errorf("set only with shared_secret"))
				}
			default:
				bad("web.link.trust", fmt.Errorf("required with mode tcp: shared_secret or mutual_tls"))
			}
		default:
			bad("web.link.mode", fmt.Errorf("required: unix or tcp (no default)"))
		}
	}
	if r := c.RemoteCLI; r != nil {
		switch r.Trust {
		case TrustSharedSecret:
			bad("remote_cli.key_file", validate.AbsPath(r.KeyFile))
			if r.CertFile != "" {
				bad("remote_cli.cert_file", fmt.Errorf("set only with mutual_tls"))
			}
		case TrustMutualTLS:
			bad("remote_cli.cert_file", validate.AbsPath(r.CertFile))
			if !validate.Within(EtcDir, r.CertFile) || r.CertFile == EtcDir {
				bad("remote_cli.cert_file", fmt.Errorf("want a file under %s", EtcDir))
			}
			if r.KeyFile != "" {
				bad("remote_cli.key_file", fmt.Errorf("set only with shared_secret"))
			}
		default:
			bad("remote_cli.trust", fmt.Errorf("required: shared_secret or mutual_tls"))
		}
		if c.Web == nil {
			bad("remote_cli", fmt.Errorf("the remote CLI entry is the CTL service's: it needs the web section"))
		}
	}
	if g := c.Gateway; g != nil {
		bad("gateway.config", validate.AbsPath(g.Config))
		bad("gateway.unit", validate.UnitName(g.Unit))
		bad("gateway.program", validate.AbsPath(g.Program))
		bad("gateway.user", validate.UserName(g.User, "gateway.user"))
		bad("gateway.group", validate.UserName(g.Group, "gateway.group"))
		bad("gateway.runtime_dir", validate.UserName(g.RuntimeDir, "gateway.runtime_dir"))
		vals := map[string]string{"gateway.program": g.Program, "gateway.config": g.Config}
		for i, a := range g.Args {
			vals[fmt.Sprintf("gateway.args[%d]", i)] = a
			if a == "" {
				bad("gateway.args", fmt.Errorf("argument %d is empty", i))
			}
		}
		for k, v := range vals {
			if strings.ContainsAny(v, " \t\n\"'\\%$;") {
				bad(k, fmt.Errorf("%q: no blanks, quotes, %%, $, ; or backslashes (it goes into the base unit)", v))
			}
		}
		if g.User == c.OpsUser || g.User == "root" {
			bad("gateway.user", fmt.Errorf("the gateway runs as its own account, not %s", g.User))
		}
		if g.Group == c.OpsGroup || g.Group == "root" || g.Group == g.User {
			bad("gateway.group", fmt.Errorf("the gateway's group is its own, not %s", g.Group))
		}
	}
	if p := c.Placement; p != nil {
		bad("placement.root", validate.AbsPath(p.Root))
		if d := path.Dir(p.Root); path.Dir(d) != "/run" || d == "/run" {
			bad("placement.root", fmt.Errorf("%q must be /run/<directory>/<name> (tmpfs, its parent made by the unit that reads it)", p.Root))
		}
		bad("placement.user", validate.UserName(p.User, "placement.user"))
		if p.User == c.OpsUser || p.User == "root" {
			bad("placement.user", fmt.Errorf("the placed files belong to their reader's account, not %s", p.User))
		}
	}
	seen := map[string]bool{}
	for _, name := range c.PrivilegedServices {
		bad("privileged_services", validate.ServiceName(name))
		if seen[name] {
			bad("privileged_services", fmt.Errorf("%q is listed twice", name))
		}
		seen[name] = true
	}
	if _, ok := LogLevels[c.Log.Level]; !ok {
		bad("log.level", fmt.Errorf("%q: want debug, info, warn or error", c.Log.Level))
	}
	sort.Slice(errs, func(i, j int) bool { return errs[i].Error() < errs[j].Error() })
	return errors.Join(errs...)
}

// LoadConfig reads and strictly decodes the configuration, which must be
// root's alone: owned by root:root, no access for group or other (it
// decides, among others, which services may run as root).
func LoadConfig(fs spi.Files, path string) (Config, error) {
	fi, err := fs.Stat(path)
	if err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	if fi.UID != 0 || fi.GID != 0 || fi.Mode&0o077 != 0 {
		return Config{}, fmt.Errorf("config %s (refusing to start): must be root:root and readable and writable by root only (owner %d:%d, mode %o)", path, fi.UID, fi.GID, fi.Mode)
	}
	b, _, err := fs.ReadFile(path, 64<<10)
	if err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	c, err := ParseConfig(b)
	if err != nil {
		return c, fmt.Errorf("config %s (refusing to start): %w", path, err)
	}
	return c, nil
}

// ParseConfig strictly decodes a configuration over the defaults: the
// file must be one JSON object without unknown or repeated fields, set
// every required field, and pass Validate.
func ParseConfig(b []byte) (Config, error) {
	c := DefaultConfig()
	keys, err := topLevelKeys(b)
	if err != nil {
		return c, err
	}
	var missing []string
	for _, k := range required {
		if !keys[k] {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return c, fmt.Errorf("missing required field(s): %s", strings.Join(missing, ", "))
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, err
	}
	if c.Web != nil && c.Web.CTLUnit == "" {
		c.Web.CTLUnit = DefaultCTLUnit
	}
	if c.Gateway != nil && c.Gateway.Unit == "" {
		c.Gateway.Unit = DefaultGatewayUnit
	}
	if c.Gateway != nil && c.Gateway.Group == "" {
		c.Gateway.Group = DefaultGatewayGroup
	}
	return c, c.Validate()
}

// topLevelKeys returns the keys of the single JSON object in b and
// refuses anything else: empty input, another JSON type, repeated keys,
// trailing data.
func topLevelKeys(b []byte) (map[string]bool, error) {
	if len(bytes.TrimSpace(b)) == 0 {
		return nil, fmt.Errorf("the file is empty")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, fmt.Errorf("want one JSON object")
	}
	keys := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		k := t.(string)
		if keys[k] {
			return nil, fmt.Errorf("field %q appears twice", k)
		}
		keys[k] = true
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return nil, fmt.Errorf("field %q: %w", k, err)
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing data after the JSON object")
	}
	return keys, nil
}

// CheckGatewayProgram holds the gateway program to its trust rule
// (machine.CheckTrustedProgram): the base unit runs it as ExecStart.
func CheckGatewayProgram(fs spi.Files, program string) error {
	if err := machine.CheckTrustedProgram(program, module.Lstat(fs)); err != nil {
		return fault.New(fault.Unsafe, "gateway.program: %v", err)
	}
	return nil
}
