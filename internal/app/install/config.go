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

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Config is the host agent configuration.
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
	// Log configures the host agent's structured log (JSON on stderr, which
	// journald stores with the unit's fields).
	Log LogConfig `json:"log"`
	// Web enables the web console: the control service may present delegation
	// tokens (absent: no connection may act for another user).
	Web *WebConfig `json:"web,omitempty"`
	// RemoteCLI is the remote CLI entry's credential, which the host agent
	// keeps and rotates (absent: no remote CLI entry). The entry itself
	// (listener, sessions) is the control service's.
	RemoteCLI *RemoteCLIConfig `json:"remote_cli,omitempty"`
	// Placement configures system.cert.place (absent: unsupported).
	Placement *PlacementConfig `json:"placement,omitempty"`
	// PrivilegedServices names the registered services that may run as
	// root: registered as root:root and with User=root/Group=root in their
	// drop-in. Nothing else of the floor changes for them; the file is
	// root's alone (LoadConfig).
	PrivilegedServices []string `json:"privileged_services,omitempty"`
	// Runtimes configures the service runtimes beside systemd (absent:
	// the defaults).
	Runtimes RuntimesConfig `json:"runtimes"`
	// Units names AirCreach's own systemd units. The section may be
	// omitted; completeUnits fills the defaults and derives an empty
	// agent_socket from the agent service name.
	Units UnitsConfig `json:"units,omitempty"`
}

// UnitsConfig is the units section: the control service, the host agent
// and its socket, and the two gateway sockets. Empty fields take the
// defaults; an empty AgentSocket is derived as the agent's noun plus
// ".socket".
type UnitsConfig struct {
	Control      string `json:"control,omitempty"`
	Agent        string `json:"agent,omitempty"`
	AgentSocket  string `json:"agent_socket,omitempty"`
	GatewayHTTP  string `json:"gateway_http,omitempty"`
	GatewayHTTPS string `json:"gateway_https,omitempty"`
}

// RuntimesConfig is the runtimes section: where each runtime's engine
// is reached.
type RuntimesConfig struct {
	Docker DockerRuntimeConfig `json:"docker"`
	Kube   KubeRuntimeConfig   `json:"kube"`
}

// DockerRuntimeConfig is where the engine's API listens (rootful; default
// dockerd's /var/run/docker.sock; Podman's API service is
// /run/podman/podman.sock), the engine's units on D-Bus (default
// docker.service and docker.socket; Podman: podman.service and
// podman.socket) and the engine's configuration file (default
// /etc/docker/daemon.json).
type DockerRuntimeConfig struct {
	Socket     string `json:"socket"`
	EngineUnit string `json:"engine_unit,omitempty"`
	SocketUnit string `json:"socket_unit,omitempty"`
	DaemonJSON string `json:"daemon_json,omitempty"`
}

// KubeRuntimeConfig is where the host agent reaches the cluster API.
type KubeRuntimeConfig struct {
	Kubeconfig  string   `json:"kubeconfig,omitempty"`
	Namespaces  []string `json:"namespaces,omitempty"`
	AllowRemote bool     `json:"allow_remote,omitempty"`
}

// RemoteCLIConfig is the remote CLI section of the host agent: the entry's
// server bundle the link CA issues (certificate named api.RemoteServerName,
// its key, the CA certificate; root:<control service group> 0640) while remote
// hosts present certificates the link CA signed (cert.remote_cli.issue). The
// host agent renews it and reports its generation (system.config.show).
type RemoteCLIConfig struct {
	CertFile string `json:"cert_file"`
}

// PlacementConfig is the placement section (system.cert.place): Root is
// the one directory certificates are placed under, /run/<dir>/<name>
// (tmpfs; its parent is the control service's runtime directory, not the
// host agent's to make). The placed files belong to the control service's account
// (web.delegate_user; the directory 0700, the files 0600): its gateway
// child reads them.
type PlacementConfig struct {
	Root string `json:"root"`
}

// WebConfig is the web section: the control service's account, the session
// lifetime and the read-only switch. Every field is required when the
// section is present. Any enabled account of the account store with a
// password may sign in on the web; root is not an account.
type WebConfig struct {
	// DelegateUser is the account the control service runs as: the host agent
	// takes its link connections as the control service (the session
	// lifetime, the web's read-only mode and the OIDC issuer are the control
	// service's own configuration).
	DelegateUser string `json:"delegate_user"`
	// Link is how the control service reaches the host agent.
	Channel ChannelConfig `json:"channel"`
	// GatewayListen is where the control service's gateway child listens
	// (absent: no gateway): admin install writes a socket unit for each
	// address, which the control service's unit requires; systemd binds them
	// and the control service hands them to its child.
	GatewayListen *GatewayListen `json:"gateway_listen,omitempty"`
}

// GatewayListen is web.gateway_listen, the gateway module's public
// listeners: the HTTP and HTTPS addresses, host:port or :port for every
// address, any ports (":8080" and ":320" as well as ":80" and ":443"; both
// required). Setting it turns the gateway module on: admin install also
// puts the gateway program in place.
type GatewayListen struct {
	HTTP  string `json:"http"`
	HTTPS string `json:"https"`
}

// Link modes and trust strategies.
const (
	// ChannelUnix (default): the control service dials api.sock; SO_PEERCRED
	// identifies its account.
	ChannelUnix = "unix"
	// ChannelTCP (alternative): the host agent also listens on TCP, on any
	// address, and admits a connection by its TLS handshake: the host agent's
	// link CA issues the control service a client certificate (the bundle at
	// cert_file).
	ChannelTCP = "tcp"
)

// ChannelConfig is the control service → daemon link. The mode has no default.
type ChannelConfig struct {
	Mode   string `json:"mode"`
	Listen string `json:"listen,omitempty"`
	// CertFile is where the link CA writes the control service's bundle (mode
	// tcp; under <root>/.airctl/secrets/channels).
	CertFile string `json:"cert_file,omitempty"`
}

// LogConfig is the log section.
type LogConfig struct {
	// Level is debug, info, warn or error.
	Level string `json:"level"`
}

// LogLevels are the accepted log levels.
var LogLevels = map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError}

// Default unit names. AgentSocket stays empty in the base defaults so
// ParseConfig can derive it after a file changes units.agent; DefaultConfig
// then completes it to DefaultAgentSocket.
const (
	DefaultControlUnit        = "airctl.service"
	DefaultAgentUnit          = "airctld.service"
	DefaultAgentSocket        = "airctld.socket"
	DefaultGatewayHTTPSocket  = "airctl-http.socket"
	DefaultGatewayHTTPSSocket = "airctl-https.socket"
)

// Docker unit names used when the runtimes section leaves them empty.
const (
	defaultDockerEngineUnit = "docker.service"
	defaultDockerSocketUnit = "docker.socket"
)

// DefaultConfig is used by admin install for a fresh configuration.
func DefaultConfig() Config {
	c := baseConfig()
	_ = c.completeUnits()
	return c
}

// baseConfig is DefaultConfig before units are completed: agent_socket
// stays empty so a later completeUnits can derive it.
func baseConfig() Config {
	return Config{Root: layout.DefaultRoot, OpsUser: "ops", OpsGroup: "ops", UnitDir: "/etc/systemd/system",
		SshdConfig: "/etc/ssh/sshd_config.d", SshdBinary: "/usr/sbin/sshd", SshUnit: "ssh.service",
		AptGet: "/usr/bin/apt-get", Socket: "/run/airctl/api.sock", Log: LogConfig{Level: "info"},
		Runtimes: RuntimesConfig{Docker: DockerRuntimeConfig{Socket: "/var/run/docker.sock", EngineUnit: defaultDockerEngineUnit, SocketUnit: defaultDockerSocketUnit,
			DaemonJSON: "/etc/docker/daemon.json"}},
		Units: UnitsConfig{Control: DefaultControlUnit, Agent: DefaultAgentUnit,
			GatewayHTTP: DefaultGatewayHTTPSocket, GatewayHTTPS: DefaultGatewayHTTPSSocket}}
}

// completeUnits fills empty unit names and derives an empty agent_socket
// from the agent service name. It is the only place those defaults live.
func (c *Config) completeUnits() error {
	if c.Units.Control == "" {
		c.Units.Control = DefaultControlUnit
	}
	if c.Units.Agent == "" {
		c.Units.Agent = DefaultAgentUnit
	}
	if c.Units.GatewayHTTP == "" {
		c.Units.GatewayHTTP = DefaultGatewayHTTPSocket
	}
	if c.Units.GatewayHTTPS == "" {
		c.Units.GatewayHTTPS = DefaultGatewayHTTPSSocket
	}
	if c.Units.AgentSocket == "" {
		if err := validate.UnitName(c.Units.Agent); err != nil {
			return fmt.Errorf("field %q: %w", "units.agent", err)
		}
		c.Units.AgentSocket = strings.TrimSuffix(c.Units.Agent, ".service") + ".socket"
	}
	return nil
}

// ControlUnit is the control service's unit when a web section is present.
func (c Config) ControlUnit() string {
	if c.Web == nil {
		return ""
	}
	return c.Units.Control
}

// ProtectedUnits are AirCreach's own units: the host agent service and
// socket, the two gateway sockets, and the control service when web is on.
func (c Config) ProtectedUnits() []string {
	out := []string{c.Units.Agent, c.Units.AgentSocket, c.Units.GatewayHTTP, c.Units.GatewayHTTPS}
	if u := c.ControlUnit(); u != "" {
		out = append(out, u)
	}
	return out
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
		"sshd": c.SshdBinary, "apt_get": c.AptGet, "socket": c.Socket, "runtimes.docker.socket": c.Runtimes.Docker.Socket} {
		bad(field, validate.AbsPath(p))
	}
	if d := c.Runtimes.Docker; d.DaemonJSON != "" {
		bad("runtimes.docker.daemon_json", validate.AbsPath(d.DaemonJSON))
	}
	if u := c.Runtimes.Docker.EngineUnit; u != "" {
		bad("runtimes.docker.engine_unit", validate.UnitName(u))
	}
	if u := c.Runtimes.Docker.SocketUnit; u != "" {
		bad("runtimes.docker.socket_unit", validate.SocketUnitName(u))
	}
	bad("ops_user", validate.UserName(c.OpsUser, "ops_user"))
	bad("ops_group", validate.UserName(c.OpsGroup, "ops_group"))
	bad("ssh_unit", validate.UnitName(c.SshUnit))
	if w := c.Web; w != nil {
		bad("web.delegate_user", validate.UserName(w.DelegateUser, "web.delegate_user"))
		if w.DelegateUser == "root" || w.DelegateUser == c.OpsUser {
			bad("web.delegate_user", fmt.Errorf("the control service needs its own account (not root or the ops user)"))
		}
		if l := w.GatewayListen; l != nil {
			bad("web.gateway_listen.http", validate.ListenAddr(l.HTTP))
			bad("web.gateway_listen.https", validate.ListenAddr(l.HTTPS))
			if l.HTTP == l.HTTPS || listenPort(l.HTTP) == listenPort(l.HTTPS) && (strings.HasPrefix(l.HTTP, ":") || strings.HasPrefix(l.HTTPS, ":")) {
				bad("web.gateway_listen", fmt.Errorf("http and https need two addresses"))
			}
		}
		l := w.Channel
		switch l.Mode {
		case ChannelUnix:
			if l.Listen != "" || l.CertFile != "" {
				bad("web.channel", fmt.Errorf("mode unix takes no listen or cert_file"))
			}
		case ChannelTCP:
			ap, err := netip.ParseAddrPort(l.Listen)
			if err != nil || ap.Port() == 0 {
				bad("web.channel.listen", fmt.Errorf("want address:port"))
			}
			bad("web.channel.cert_file", validate.AbsPath(l.CertFile))
			if dir := (layout.Layout{Root: c.Root}).Channels(); !validate.Within(dir, l.CertFile) || l.CertFile == dir {
				bad("web.channel.cert_file", fmt.Errorf("want a file under %s", dir))
			}
		default:
			bad("web.channel.mode", fmt.Errorf("required: unix or tcp (no default)"))
		}
	}
	if r := c.RemoteCLI; r != nil {
		bad("remote_cli.cert_file", validate.AbsPath(r.CertFile))
		if dir := (layout.Layout{Root: c.Root}).Channels(); !validate.Within(dir, r.CertFile) || r.CertFile == dir {
			bad("remote_cli.cert_file", fmt.Errorf("want a file under %s", dir))
		}
		if c.Web == nil {
			bad("remote_cli", fmt.Errorf("the remote CLI entry is the control service's: it needs the web section"))
		}
	}
	if p := c.Placement; p != nil {
		bad("placement.root", validate.AbsPath(p.Root))
		if d := path.Dir(p.Root); path.Dir(d) != "/run" || d == "/run" {
			bad("placement.root", fmt.Errorf("%q must be /run/<directory>/<name> (tmpfs, its parent made by the unit that reads it)", p.Root))
		}
		if c.Web == nil {
			bad("placement", fmt.Errorf("the placed files are the control service's gateway's: it needs the web section"))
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
	bad("units.control", validate.UnitName(c.Units.Control))
	bad("units.agent", validate.UnitName(c.Units.Agent))
	bad("units.agent_socket", validate.SocketUnitName(c.Units.AgentSocket))
	bad("units.gateway_http", validate.SocketUnitName(c.Units.GatewayHTTP))
	bad("units.gateway_https", validate.SocketUnitName(c.Units.GatewayHTTPS))
	seenUnits := map[string]string{}
	for _, u := range []struct{ field, name string }{
		{"units.control", c.Units.Control},
		{"units.agent", c.Units.Agent},
		{"units.agent_socket", c.Units.AgentSocket},
		{"units.gateway_http", c.Units.GatewayHTTP},
		{"units.gateway_https", c.Units.GatewayHTTPS},
	} {
		if u.name == "" {
			continue
		}
		if prev, ok := seenUnits[u.name]; ok {
			bad(u.field, fmt.Errorf("%q is already used by %s", u.name, prev))
			continue
		}
		seenUnits[u.name] = u.field
	}
	engine, sock := c.Runtimes.Docker.EngineUnit, c.Runtimes.Docker.SocketUnit
	if engine == "" {
		engine = defaultDockerEngineUnit
	}
	if sock == "" {
		sock = defaultDockerSocketUnit
	}
	reserved := map[string]string{}
	if c.SshUnit != "" {
		reserved[c.SshUnit] = "ssh_unit"
	}
	if engine != "" {
		reserved[engine] = "runtimes.docker.engine_unit"
	}
	if sock != "" {
		reserved[sock] = "runtimes.docker.socket_unit"
	}
	for _, u := range []struct{ field, name string }{
		{"units.control", c.Units.Control},
		{"units.agent", c.Units.Agent},
		{"units.agent_socket", c.Units.AgentSocket},
		{"units.gateway_http", c.Units.GatewayHTTP},
		{"units.gateway_https", c.Units.GatewayHTTPS},
	} {
		if u.name == "" {
			continue
		}
		if other, ok := reserved[u.name]; ok {
			bad(u.field, fmt.Errorf("%q is already used by %s", u.name, other))
		}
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
	c := baseConfig()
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
	if err := c.completeUnits(); err != nil {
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

// listenPort is the port of a listening address.
func listenPort(a string) string { return a[strings.LastIndex(a, ":")+1:] }

// SetGatewayListen sets the addresses of web.gateway_listen (admin
// install --gateway-http/--gateway-https; "" keeps the address in force).
// The gateway module needs the web section, and turning it on takes both
// addresses.
func (c *Config) SetGatewayListen(http, https string) error {
	if http == "" && https == "" {
		return nil
	}
	if c.Web == nil {
		return fmt.Errorf("the gateway module needs the web section (web.delegate_user, web.channel) in %s", layout.Layout{Root: c.Root}.Config())
	}
	l := GatewayListen{}
	if c.Web.GatewayListen != nil {
		l = *c.Web.GatewayListen
	}
	if http != "" {
		l.HTTP = http
	}
	if https != "" {
		l.HTTPS = https
	}
	if l.HTTP == "" || l.HTTPS == "" {
		return fmt.Errorf("turning the gateway module on takes both addresses: --gateway-http and --gateway-https")
	}
	w := *c.Web
	w.GatewayListen = &l
	c.Web = &w
	return c.Validate()
}
