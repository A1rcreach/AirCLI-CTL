package install

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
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
	// ReconcileInterval is the period of the reconcile loop in seconds
	// (0 = 60); unit signals trigger passes in between.
	ReconcileInterval int `json:"reconcile_interval_seconds,omitempty"`
	// Log configures the daemon's structured log (JSON on stderr, which
	// journald stores with the unit's fields).
	Log LogConfig `json:"log"`
	// Web enables the web console: the CTL service may present delegation
	// tokens (absent: no connection may act for another user).
	Web *WebConfig `json:"web,omitempty"`
	// RemoteCLI is the remote CLI entry's link key, which the daemon
	// keeps and rotates (absent: no remote CLI entry). The entry itself
	// (listener, sessions) is the CTL service's.
	RemoteCLI *RemoteCLIConfig `json:"remote_cli,omitempty"`
	// Gateway configures the gateway module's runtime (absent: sites can
	// be stored but gateway.apply is unsupported).
	Gateway *GatewayConfig `json:"gateway,omitempty"`
}

// RemoteCLIConfig is the remote CLI section of the daemon: the link key
// file admitting the CTL service's remote CLI entry (root:<CTL service
// group>, at most 0640, like the CTL link's key; the remote user keeps a
// copy of their own, mode 0600). The daemon only rotates it and reports
// its versions (system.link.* with link "remote").
type RemoteCLIConfig struct {
	KeyFile string `json:"key_file"`
}

// GatewayConfig is the gateway section. Caddy is built in: AdminSocket
// is its admin API (the rendered configuration keeps it there); Config is
// the Caddyfile Caddy starts from (its directory must belong to the
// gateway account); the console route reaches the CTL service at exactly
// one of ConsoleSocket or ConsoleAddr.
type GatewayConfig struct {
	AdminSocket string `json:"admin_socket"`
	Config      string `json:"config"`
	// Unit is the gateway program's systemd unit (gateway status/restart).
	Unit          string `json:"unit"`
	ConsoleSocket string `json:"console_socket,omitempty"`
	ConsoleAddr   string `json:"console_addr,omitempty"`
}

// WebConfig is the web section: the CTL service's account, the session
// lifetime and the read-only switch. Every field is required when the
// section is present. Any enabled account of the account store with a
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
	// restart restarts it).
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
)

// LinkConfig is the CTL service → daemon link. The mode has no default;
// tcp needs a trust strategy.
type LinkConfig struct {
	Mode    string `json:"mode"`
	Listen  string `json:"listen,omitempty"`
	Trust   string `json:"trust,omitempty"`
	KeyFile string `json:"key_file,omitempty"`
}

// LogConfig is the log section.
type LogConfig struct {
	// Level is debug, info, warn or error.
	Level string `json:"level"`
}

// LogLevels are the accepted log levels.
var LogLevels = map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError}

// ReconcileEvery returns the reconcile period.
func (c Config) ReconcileEvery() time.Duration {
	if c.ReconcileInterval == 0 {
		return time.Minute
	}
	return time.Duration(c.ReconcileInterval) * time.Second
}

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
	if c.ReconcileInterval < 0 || c.ReconcileInterval > 86400 {
		bad("reconcile_interval_seconds", fmt.Errorf("%d is out of range 0..86400", c.ReconcileInterval))
	}
	if w := c.Web; w != nil {
		bad("web.delegate_user", validate.UserName(w.DelegateUser, "web.delegate_user"))
		if w.DelegateUser == "root" || w.DelegateUser == c.OpsUser {
			bad("web.delegate_user", fmt.Errorf("the CTL service needs its own account (not root or the ops user)"))
		}
		bad("web.ctl_unit", validate.UnitName(w.CTLUnit))
		l := w.Link
		switch l.Mode {
		case LinkUnix:
			if l.Listen != "" || l.Trust != "" || l.KeyFile != "" {
				bad("web.link", fmt.Errorf("mode unix takes no listen, trust or key_file"))
			}
		case LinkTCP:
			if ap, err := netip.ParseAddrPort(l.Listen); err != nil || !ap.Addr().IsLoopback() || ap.Port() == 0 {
				bad("web.link.listen", fmt.Errorf("want a loopback address:port"))
			}
			switch l.Trust {
			case TrustSharedSecret:
				bad("web.link.key_file", validate.AbsPath(l.KeyFile))
			case "mutual_tls":
				bad("web.link.trust", fmt.Errorf("mutual_tls arrives with the certificate module; use shared_secret"))
			default:
				bad("web.link.trust", fmt.Errorf("required with mode tcp: shared_secret"))
			}
		default:
			bad("web.link.mode", fmt.Errorf("required: unix or tcp (no default)"))
		}
	}
	if r := c.RemoteCLI; r != nil {
		bad("remote_cli.key_file", validate.AbsPath(r.KeyFile))
		if c.Web == nil {
			bad("remote_cli", fmt.Errorf("the remote CLI entry is the CTL service's: it needs the web section"))
		}
	}
	if g := c.Gateway; g != nil {
		bad("gateway.admin_socket", validate.AbsPath(g.AdminSocket))
		bad("gateway.config", validate.AbsPath(g.Config))
		bad("gateway.unit", validate.UnitName(g.Unit))
		switch {
		case (g.ConsoleSocket == "") == (g.ConsoleAddr == ""):
			bad("gateway", fmt.Errorf("set exactly one of console_socket and console_addr"))
		case g.ConsoleSocket != "":
			bad("gateway.console_socket", validate.AbsPath(g.ConsoleSocket))
		default:
			if ap, err := netip.ParseAddrPort(g.ConsoleAddr); err != nil || !ap.Addr().IsLoopback() || ap.Port() == 0 {
				bad("gateway.console_addr", fmt.Errorf("want a loopback address:port"))
			}
		}
	}
	if _, ok := LogLevels[c.Log.Level]; !ok {
		bad("log.level", fmt.Errorf("%q: want debug, info, warn or error", c.Log.Level))
	}
	sort.Slice(errs, func(i, j int) bool { return errs[i].Error() < errs[j].Error() })
	return errors.Join(errs...)
}

// LoadConfig reads and strictly decodes the configuration.
func LoadConfig(fs port.Files, path string) (Config, error) {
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
