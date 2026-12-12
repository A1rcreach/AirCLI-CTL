// Package ctlservice is the CTL service (airctl ctl-service): the HTTP
// service the web console talks to. The gateway module forwards browser
// requests to it; it signs users in through identity.login, keeps their
// delegation token in a session cookie, and forwards each operation to
// the daemon over its link, presenting the token. The link to the daemon
// carries the mutual credential (unix socket + SO_PEERCRED by default,
// loopback TCP + shared secret as the alternative): the CTL service
// presents it, the daemon verifies it. The gateway holds no credential.
package ctlservice

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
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
}

// Modes and trust strategies.
const (
	ModeUnix          = "unix"
	ModeTCP           = "tcp"
	TrustSharedSecret = "shared_secret"
)

// ListenConfig is the gateway-facing listener: a unix socket (mode 0660,
// owned by the gateway's group) or a loopback TCP address.
type ListenConfig struct {
	Mode  string `json:"mode"`
	Path  string `json:"path,omitempty"`
	Group string `json:"group,omitempty"`
	Addr  string `json:"addr,omitempty"`
}

// LinkConfig is the daemon link: api.sock (default) or loopback TCP with
// a trust strategy (shared_secret now; mutual TLS comes with the
// certificate module).
type LinkConfig struct {
	Mode       string `json:"mode"`
	Socket     string `json:"socket,omitempty"`
	Addr       string `json:"addr,omitempty"`
	Trust      string `json:"trust,omitempty"`
	SecretFile string `json:"secret_file,omitempty"`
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
		if d.Addr != "" || d.Trust != "" || d.SecretFile != "" {
			bad("daemon", "addr, trust and secret_file are set only with mode tcp")
		}
	case ModeTCP:
		if !loopback(d.Addr) {
			bad("daemon.addr", "want a loopback address:port")
		}
		if d.Socket != "" {
			bad("daemon.socket", "set only with mode unix")
		}
		switch d.Trust {
		case TrustSharedSecret:
			if !absPath(d.SecretFile) {
				bad("daemon.secret_file", "want an absolute clean path")
			}
		case "mutual_tls":
			bad("daemon.trust", "mutual_tls arrives with the certificate module; use shared_secret")
		default:
			bad("daemon.trust", "required with mode tcp: shared_secret")
		}
	default:
		bad("daemon.mode", "choose unix or tcp (no default)")
	}
	if len(errs) == 0 {
		return nil
	}
	sort.Strings(errs)
	return errors.New("ctl-service config (refusing to start): " + strings.Join(errs, "; "))
}
