// Package server is the control service (airctl ctl-service): the HTTP
// service the web console talks to. The gateway module forwards browser
// requests to it; it signs users in through identity.login, keeps their
// delegation token in a session cookie, and forwards each operation to
// the host agent over its link, presenting the token. The link to the host agent
// carries the mutual credential (unix socket + SO_PEERCRED by default,
// TCP + mutual TLS as the alternative): the control service presents it, the
// host agent verifies it. The gateway holds no credential.
package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/oidc"
)

// Config is the control service configuration. Modes have no defaults.
// ControlRole selects which subsystems ctl-service activates.
type ControlRole string

const (
	RoleStandalone ControlRole = "standalone"
	RoleHub        ControlRole = "hub"
	RoleSpoke      ControlRole = "spoke"
)

type Config struct {
	// Role is "standalone" (default), "hub", or "spoke".
	Role ControlRole `json:"role,omitempty"`
	// AllowedHosts are the Host headers the service answers (DNS rebinding).
	AllowedHosts []string `json:"allowed_hosts"`
	// Listen is where the gateway module reaches the service.
	Listen ListenConfig `json:"listen"`
	// Daemon is the link to the host agent.
	Agent ChannelConfig `json:"agent"`
	// LocalSocket is the socket of the local CLI (default LocalSocket).
	LocalSocket string `json:"local_socket,omitempty"`
	// SessionTTL is a web session's lifetime in seconds.
	SessionTTL int `json:"session_ttl_seconds"`
	// ReadOnly refuses every write that comes in over the web (required).
	ReadOnly *bool `json:"read_only"`
	// OIDCIssuer is the https URL the service is reached at as an OIDC
	// provider ("" = provider off).
	OIDCIssuer string `json:"oidc_issuer,omitempty"`
	// NotifyChannels enables notification channels beyond the inbox.
	NotifyChannels []string `json:"notify_channels,omitempty"`
	// Webhooks configures outbound HTTPS notification webhooks.
	Webhooks []WebhookConfig `json:"webhooks,omitempty"`
	// RemoteCLI is the listener remote airctl instances connect to
	// (absent: none).
	RemoteCLI *RemoteCLIConfig `json:"remote_cli,omitempty"`
	// ACME is where site certificates are ordered (absent: cert acme
	// issue is refused).
	ACME *ACMEConfig `json:"acme,omitempty"`
	// NodeHub is the multi-node session listener (absent: hub listen off).
	NodeHub *NodeHubConfig `json:"node_hub,omitempty"`
	// Gateway is the gateway program this service runs as its child
	// (absent: no gateway; the sockets of web.gateway_listen are then
	// not passed either).
	Gateway *GatewayConfig `json:"gateway,omitempty"`
	// MetricsListen is an optional loopback host:port for /metrics (OpenMetrics).
	MetricsListen string `json:"metrics_listen,omitempty"`
}

// WebhookConfig configures one outbound HTTPS notification webhook.
type WebhookConfig struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	Secret string `json:"secret,omitempty"`
	Format string `json:"format,omitempty"`
	// Locale is the catalog language of the rendered title and body (zh-CN or en). Empty means en.
	Locale string `json:"locale,omitempty"`
}

// ControlRole returns the effective role (defaulting empty to RoleStandalone).
func (c Config) ControlRole() ControlRole {
	if c.Role == "" {
		return RoleStandalone
	}
	return c.Role
}

// GatewayConfig is the gateway section (the gateway module): Program is
// the gateway program (default: the managed program, the build AirCreach
// installs and keeps itself in its own tree, <root>/.airctl/programs/gateway;
// another path is a program the operator
// provides and keeps; its whole chain root's: trustpath.Check), Dir the directory of its
// generations (default DefaultGatewayDir, under this service's runtime
// directory; emptied at start), GraceSeconds how long a generation that
// was handed over (the program's file replaced) finishes its open
// connections (1-300, default DefaultGatewayGrace).
type GatewayConfig struct {
	Program      string `json:"program,omitempty"`
	Dir          string `json:"dir,omitempty"`
	GraceSeconds int    `json:"grace_seconds,omitempty"`
}

// Gateway defaults (the generations live in the runtime directory).
const (
	DefaultGatewayDir   = "/run/airctl-ctl/gateway"
	DefaultGatewayGrace = 30 * time.Second
)

// ProgramPath is the gateway program in force; managed is the program
// AirCreach manages in its tree (layout GatewayProgram), the default.
func (g GatewayConfig) ProgramPath(managed string) string {
	if g.Program == "" {
		return managed
	}
	return g.Program
}

// Managed reports whether AirCreach installs and keeps the program in
// force: it lies in the directory of the managed program (its tree's
// programs).
func (g GatewayConfig) Managed(managed string) bool {
	return filepath.Dir(g.ProgramPath(managed)) == filepath.Dir(managed)
}

// Grace is the grace period in force.
func (g GatewayConfig) Grace() time.Duration {
	if g.GraceSeconds == 0 {
		return DefaultGatewayGrace
	}
	return time.Duration(g.GraceSeconds) * time.Second
}

// GatewayDir is the generations' directory in force.
func (g GatewayConfig) GatewayDir() string {
	if g.Dir == "" {
		return DefaultGatewayDir
	}
	return g.Dir
}

// ACMEConfig is the ACME directory (an https URL) and the account's
// contact URLs (mailto:…).
type ACMEConfig struct {
	Directory     string   `json:"directory"`
	Contact       []string `json:"contact,omitempty"`
	DNS01Endpoint string   `json:"dns01_endpoint,omitempty"`
	DNS01Token    string   `json:"dns01_token,omitempty"`
}

// RemoteCLIConfig is the remote CLI entry: a TCP listener on any address
// and the entry's server bundle the host agent's link CA issues (cert_file),
// admitting a remote certificate the link CA signed and has not revoked
// (the host agent checks every connection). SessionTTL is the lifetime of a
// session opened with "identity login --remote".
type RemoteCLIConfig struct {
	Listen     string `json:"listen"`
	CertFile   string `json:"cert_file"`
	SessionTTL int    `json:"session_ttl_seconds"`
}

// NodeHubConfig is the hub node-session TCP listen address (mTLS).
type NodeHubConfig struct {
	Listen string `json:"listen"`
}

// SessionTTLs are the session lifetimes the entries open.
func (c Config) SessionTTLs() (web, remote time.Duration) {
	web = time.Duration(c.SessionTTL) * time.Second
	if c.RemoteCLI != nil {
		remote = time.Duration(c.RemoteCLI.SessionTTL) * time.Second
	}
	return web, remote
}

// LocalSocketPath is the local socket in force.
func (c Config) LocalSocketPath() string {
	if c.LocalSocket == "" {
		return LocalSocket
	}
	return c.LocalSocket
}

// Link and listener modes.
const (
	ModeUnix = "unix"
	ModeTCP  = "tcp"
)

// ListenConfig is the gateway-facing listener: a unix socket (mode 0600:
// the gateway is this service's child, running as its account) or a
// loopback TCP address.
type ListenConfig struct {
	Mode string `json:"mode"`
	Path string `json:"path,omitempty"`
	Addr string `json:"addr,omitempty"`
}

// ChannelConfig is the host agent link: api.sock (default) or TCP with mutual TLS
// (cert_file is the bundle the host agent's link CA issues: client
// certificate, key and CA certificate).
type ChannelConfig struct {
	Mode     string `json:"mode"`
	Socket   string `json:"socket,omitempty"`
	Addr     string `json:"addr,omitempty"`
	CertFile string `json:"cert_file,omitempty"`
}

var hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$`)

// Parse strictly decodes a configuration and reports every problem.
func Parse(b []byte) (Config, error) {
	var c Config
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("ctl-service config: %w", err)
	}
	if dec.More() {
		return c, errors.New("ctl-service config: trailing data")
	}
	return c, c.Validate()
}

func loopback(s string) bool {
	ap, err := netip.ParseAddrPort(s)
	return err == nil && ap.Addr().IsLoopback()
}

func absPath(p string) bool { return p != "" && filepath.IsAbs(p) && filepath.Clean(p) == p }

// Validate reports every problem, each naming its field.
func (c Config) Validate() error {
	var errs []string
	bad := func(field, msg string) { errs = append(errs, fmt.Sprintf("field %q: %s", field, msg)) }
	switch c.ControlRole() {
	case RoleStandalone:
	case RoleHub:
		if c.NodeHub == nil || c.NodeHub.Listen == "" {
			bad("node_hub.listen", "required when role is hub")
		}
	case RoleSpoke:
		if c.NodeHub != nil {
			bad("node_hub", "forbidden when role is spoke")
		}
		if c.OIDCIssuer != "" {
			bad("oidc_issuer", "forbidden when role is spoke")
		}
		if c.Gateway != nil {
			bad("gateway", "forbidden when role is spoke")
		}
	default:
		bad("role", "must be standalone, hub, or spoke")
	}
	if c.MetricsListen != "" {
		host, port, err := net.SplitHostPort(c.MetricsListen)
		if err != nil || port == "" {
			bad("metrics_listen", "want loopback host:port")
		} else if ip := net.ParseIP(host); (ip == nil || !ip.IsLoopback()) && host != "localhost" {
			bad("metrics_listen", "must bind to a loopback address (127.0.0.1 or ::1)")
		}
	}
	if a := c.ACME; a != nil {
		if u, err := url.Parse(a.Directory); err != nil || u.Scheme != "https" || u.Host == "" {
			bad("acme.directory", "want an https URL")
		}
		for _, ct := range a.Contact {
			if !strings.HasPrefix(ct, "mailto:") {
				bad("acme.contact", fmt.Sprintf("%q is not a mailto: URL", ct))
			}
		}
	}
	if g := c.Gateway; g != nil {
		if g.Program != "" && !absPath(g.Program) {
			bad("gateway.program", "want an absolute clean path (absent: the managed program <root>/.airctl/programs/gateway)")
		}
		if g.Dir != "" && (!absPath(g.Dir) || strings.ContainsAny(g.Dir, " \t\n|\"'{}")) {
			bad("gateway.dir", "want an absolute clean path without blanks, quotes, braces or |")
		}
		if g.GraceSeconds < 0 || g.GraceSeconds > 300 {
			bad("gateway.grace_seconds", "want 1 to 300 (absent: 30)")
		}
	}
	if len(c.AllowedHosts) == 0 {
		bad("allowed_hosts", "at least one host required")
	}
	for _, h := range c.AllowedHosts {
		if !hostRe.MatchString(h) {
			bad("allowed_hosts", fmt.Sprintf("%q is not a host name", h))
		}
	}
	switch l := c.Listen; l.Mode {
	case ModeUnix:
		if !absPath(l.Path) {
			bad("listen.path", "want an absolute clean path")
		}
		if l.Addr != "" {
			bad("listen.addr", "set only with mode tcp")
		}
	case ModeTCP:
		if !loopback(l.Addr) {
			bad("listen.addr", "want a loopback address:port")
		}
		if l.Path != "" {
			bad("listen.path", "set only with mode unix")
		}
	default:
		bad("listen.mode", "choose unix or tcp (no default)")
	}
	switch d := c.Agent; d.Mode {
	case ModeUnix:
		if !absPath(d.Socket) {
			bad("agent.socket", "want an absolute clean path")
		}
		if d.Addr != "" || d.CertFile != "" {
			bad("agent", "addr and cert_file are set only with mode tcp")
		}
	case ModeTCP:
		if d.Socket != "" {
			bad("agent.socket", "set only with mode unix")
		}
		if h, p, err := net.SplitHostPort(d.Addr); err != nil || h == "" || p == "" || p == "0" {
			bad("agent.addr", "want host:port")
		}
		if !absPath(d.CertFile) {
			bad("agent.cert_file", "want an absolute clean path")
		}
	default:
		bad("agent.mode", "choose unix or tcp (no default)")
	}
	if c.LocalSocket != "" && !absPath(c.LocalSocket) {
		bad("local_socket", "want an absolute clean path")
	}
	if c.SessionTTL < 300 || c.SessionTTL > 7*86400 {
		bad("session_ttl_seconds", fmt.Sprintf("%d is out of range 300..604800", c.SessionTTL))
	}
	if c.ReadOnly == nil {
		bad("read_only", "required (true or false)")
	}
	if c.OIDCIssuer != "" {
		if err := oidc.Issuer(c.OIDCIssuer); err != nil {
			bad("oidc_issuer", err.Error())
		}
	}
	if r := c.RemoteCLI; r != nil {
		if h, p, err := net.SplitHostPort(r.Listen); err != nil || p == "" || p == "0" || (h != "" && net.ParseIP(h) == nil) {
			bad("remote_cli.listen", "want address:port")
		}
		if !absPath(r.CertFile) {
			bad("remote_cli.cert_file", "want an absolute clean path")
		}
		if r.SessionTTL < 300 || r.SessionTTL > 7*86400 {
			bad("remote_cli.session_ttl_seconds", fmt.Sprintf("%d is out of range 300..604800", r.SessionTTL))
		}
	}
	if n := c.NodeHub; n != nil {
		if h, p, err := net.SplitHostPort(n.Listen); err != nil || p == "" || p == "0" || (h != "" && net.ParseIP(h) == nil) {
			bad("node_hub.listen", "want address:port")
		}
	}
	for i, w := range c.Webhooks {
		switch w.Locale {
		case "", "en", "zh-CN":
		default:
			bad(fmt.Sprintf("webhooks[%d].locale", i), "want zh-CN or en")
		}
	}
	if len(errs) == 0 {
		return nil
	}
	sort.Strings(errs)
	return errors.New("ctl-service config (refusing to start): " + strings.Join(errs, "; "))
}
