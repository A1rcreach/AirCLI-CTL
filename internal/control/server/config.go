// Package server is the CTL service (airctl ctl-service): the HTTP
// service the web console talks to. The gateway module forwards browser
// requests to it; it signs users in through identity.login, keeps their
// delegation token in a session cookie, and forwards each operation to
// the daemon over its link, presenting the token. The link to the daemon
// carries the mutual credential (unix socket + SO_PEERCRED by default,
// loopback TCP + shared secret as the alternative): the CTL service
// presents it, the daemon verifies it. The gateway holds no credential.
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

// ConfigPath is the CTL service configuration (root:<ctl account>, 0640).
const ConfigPath = "/etc/airctl/ctl-service.json"

// Config is the CTL service configuration. Modes have no defaults.
type Config struct {
	// AllowedHosts are the Host headers the service answers (DNS rebinding).
	AllowedHosts []string `json:"allowed_hosts"`
	// Listen is where the gateway module reaches the service.
	Listen ListenConfig `json:"listen"`
	// Daemon is the link to the daemon.
	Daemon LinkConfig `json:"daemon"`
	// LocalSocket is the socket of the local CLI (default LocalSocket).
	LocalSocket string `json:"local_socket,omitempty"`
	// Database is the CTL service's database (default DatabasePath).
	Database string `json:"database,omitempty"`
	// SessionTTL is a web session's lifetime in seconds.
	SessionTTL int `json:"session_ttl_seconds"`
	// ReadOnly refuses every write that comes in over the web (required).
	ReadOnly *bool `json:"read_only"`
	// OIDCIssuer is the https URL the service is reached at as an OIDC
	// provider ("" = provider off).
	OIDCIssuer string `json:"oidc_issuer,omitempty"`
	// NotifyChannels enables notification channels beyond the inbox.
	NotifyChannels []string `json:"notify_channels,omitempty"`
	// RemoteCLI is the listener remote airctl instances connect to
	// (absent: none).
	RemoteCLI *RemoteCLIConfig `json:"remote_cli,omitempty"`
	// ACME is where site certificates are ordered (absent: cert acme
	// issue is refused).
	ACME *ACMEConfig `json:"acme,omitempty"`
	// Gateway is how the service reaches the gateway program (absent:
	// the defaults).
	Gateway GatewayConfig `json:"gateway,omitzero"`
}

// GatewayConfig is the gateway program's management socket (it lies in
// the gateway's runtime directory: the daemon's gateway.runtime_dir) and
// the TLS address the health check dials with each site's server name.
type GatewayConfig struct {
	AdminSocket string `json:"admin_socket,omitempty"`
	TLSAddr     string `json:"tls_addr,omitempty"`
}

// Gateway defaults.
const (
	DefaultGatewayAdminSocket = "/run/airctl-gateway/admin.sock"
	DefaultGatewayTLSAddr     = "127.0.0.1:443"
)

// GatewayAdmin is the management socket in force.
func (c Config) GatewayAdmin() string {
	if c.Gateway.AdminSocket == "" {
		return DefaultGatewayAdminSocket
	}
	return c.Gateway.AdminSocket
}

// GatewayTLS is the health check's TLS address in force.
func (c Config) GatewayTLS() string {
	if c.Gateway.TLSAddr == "" {
		return DefaultGatewayTLSAddr
	}
	return c.Gateway.TLSAddr
}

// ACMEConfig is the ACME directory (an https URL) and the account's
// contact URLs (mailto:…).
type ACMEConfig struct {
	Directory string   `json:"directory"`
	Contact   []string `json:"contact,omitempty"`
}

// RemoteCLIConfig is the remote CLI entry, by trust: shared_secret, a
// loopback TCP listener (remote hosts reach it through an SSH tunnel) and
// the link key file that admits a connection (root:<CTL group>, at most
// 0640; the remote user keeps a copy of their own); mutual_tls, a
// listener on any address and the entry's server bundle the daemon's
// link CA issues (cert_file), admitting a remote certificate the link CA
// signed and has not revoked (the daemon checks every connection). Both
// carry the lifetime of a session opened with "identity login --remote".
type RemoteCLIConfig struct {
	Listen     string `json:"listen"`
	Trust      string `json:"trust"`
	KeyFile    string `json:"key_file,omitempty"`
	CertFile   string `json:"cert_file,omitempty"`
	SessionTTL int    `json:"session_ttl_seconds"`
}

// SessionTTLs are the session lifetimes the entries open.
func (c Config) SessionTTLs() (web, remote time.Duration) {
	web = time.Duration(c.SessionTTL) * time.Second
	if c.RemoteCLI != nil {
		remote = time.Duration(c.RemoteCLI.SessionTTL) * time.Second
	}
	return web, remote
}

// DatabasePath is where the CTL service keeps its database by default:
// the state directory systemd makes for airctl.service.
const DatabasePath = "/var/lib/airctl/ctl.db"

// LocalSocketPath is the local socket in force.
func (c Config) LocalSocketPath() string {
	if c.LocalSocket == "" {
		return LocalSocket
	}
	return c.LocalSocket
}

// DatabaseFile is the database in force.
func (c Config) DatabaseFile() string {
	if c.Database == "" {
		return DatabasePath
	}
	return c.Database
}

// Modes and trust strategies.
const (
	ModeUnix          = "unix"
	ModeTCP           = "tcp"
	TrustSharedSecret = "shared_secret"
	TrustMutualTLS    = "mutual_tls"
)

// ListenConfig is the gateway-facing listener: a unix socket (mode 0660,
// owned by the gateway's group) or a loopback TCP address.
type ListenConfig struct {
	Mode  string `json:"mode"`
	Path  string `json:"path,omitempty"`
	Group string `json:"group,omitempty"`
	Addr  string `json:"addr,omitempty"`
}

// LinkConfig is the daemon link: api.sock (default) or TCP with a trust
// strategy: shared_secret (loopback only, the link key file) or
// mutual_tls (any address; cert_file is the bundle the daemon's link CA
// issues: client certificate, key and CA certificate).
type LinkConfig struct {
	Mode     string `json:"mode"`
	Socket   string `json:"socket,omitempty"`
	Addr     string `json:"addr,omitempty"`
	Trust    string `json:"trust,omitempty"`
	KeyFile  string `json:"key_file,omitempty"`
	CertFile string `json:"cert_file,omitempty"`
}

var hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$`)
var groupRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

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
	if s := c.Gateway.AdminSocket; s != "" && (!absPath(s) || strings.ContainsAny(s, " \t\n|\"'{}")) {
		bad("gateway.admin_socket", "want an absolute clean path without blanks, quotes, braces or |")
	}
	if a := c.Gateway.TLSAddr; a != "" && (!loopback(a) || strings.HasSuffix(a, ":0")) {
		bad("gateway.tls_addr", "want a loopback host:port with a port")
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
		if !groupRe.MatchString(l.Group) {
			bad("listen.group", "want the gateway's group")
		}
		if l.Addr != "" {
			bad("listen.addr", "set only with mode tcp")
		}
	case ModeTCP:
		if !loopback(l.Addr) {
			bad("listen.addr", "want a loopback address:port")
		}
		if l.Path != "" || l.Group != "" {
			bad("listen", "path and group are set only with mode unix")
		}
	default:
		bad("listen.mode", "choose unix or tcp (no default)")
	}
	switch d := c.Daemon; d.Mode {
	case ModeUnix:
		if !absPath(d.Socket) {
			bad("daemon.socket", "want an absolute clean path")
		}
		if d.Addr != "" || d.Trust != "" || d.KeyFile != "" || d.CertFile != "" {
			bad("daemon", "addr, trust, key_file and cert_file are set only with mode tcp")
		}
	case ModeTCP:
		if d.Socket != "" {
			bad("daemon.socket", "set only with mode unix")
		}
		switch d.Trust {
		case TrustSharedSecret:
			if !loopback(d.Addr) {
				bad("daemon.addr", "want a loopback address:port (mutual_tls for others)")
			}
			if !absPath(d.KeyFile) {
				bad("daemon.key_file", "want an absolute clean path")
			}
			if d.CertFile != "" {
				bad("daemon.cert_file", "set only with mutual_tls")
			}
		case TrustMutualTLS:
			if h, p, err := net.SplitHostPort(d.Addr); err != nil || h == "" || p == "" || p == "0" {
				bad("daemon.addr", "want host:port")
			}
			if !absPath(d.CertFile) {
				bad("daemon.cert_file", "want an absolute clean path")
			}
			if d.KeyFile != "" {
				bad("daemon.key_file", "set only with shared_secret")
			}
		default:
			bad("daemon.trust", "required with mode tcp: shared_secret or mutual_tls")
		}
	default:
		bad("daemon.mode", "choose unix or tcp (no default)")
	}
	if c.LocalSocket != "" && !absPath(c.LocalSocket) {
		bad("local_socket", "want an absolute clean path")
	}
	if c.Database != "" && !absPath(c.Database) {
		bad("database", "want an absolute clean path")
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
		switch r.Trust {
		case TrustSharedSecret:
			if !loopback(r.Listen) {
				bad("remote_cli.listen", "want a loopback address:port (mutual_tls for others)")
			}
			if !absPath(r.KeyFile) {
				bad("remote_cli.key_file", "want an absolute clean path")
			}
			if r.CertFile != "" {
				bad("remote_cli.cert_file", "set only with mutual_tls")
			}
		case TrustMutualTLS:
			if h, p, err := net.SplitHostPort(r.Listen); err != nil || p == "" || p == "0" || (h != "" && net.ParseIP(h) == nil) {
				bad("remote_cli.listen", "want address:port")
			}
			if !absPath(r.CertFile) {
				bad("remote_cli.cert_file", "want an absolute clean path")
			}
			if r.KeyFile != "" {
				bad("remote_cli.key_file", "set only with shared_secret")
			}
		default:
			bad("remote_cli.trust", "required: shared_secret or mutual_tls")
		}
		if r.SessionTTL < 300 || r.SessionTTL > 7*86400 {
			bad("remote_cli.session_ttl_seconds", fmt.Sprintf("%d is out of range 300..604800", r.SessionTTL))
		}
	}
	if len(errs) == 0 {
		return nil
	}
	sort.Strings(errs)
	return errors.New("ctl-service config (refusing to start): " + strings.Join(errs, "; "))
}
