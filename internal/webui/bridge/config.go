// Package bridge is the gateway-mode web bridge (airctl web): it sits
// behind Caddy + Authelia, checks that each request really comes from the
// gateway (the transport), maps Remote-User to the host account the
// daemon represents, and forwards the operation to the daemon over
// api.sock as the delegate account. It serves no pages.
package bridge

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

// ConfigPath is the bridge configuration (root:airctl-web, 0640).
const ConfigPath = "/etc/airctl/web.json"

// Config is the bridge configuration. Every field is required; the
// transport mode has no default.
type Config struct {
	// Socket is the daemon socket the bridge dials as the delegate account.
	Socket string `json:"socket"`
	// AllowedHosts are the Host headers the bridge answers (DNS rebinding).
	AllowedHosts []string `json:"allowed_hosts"`
	// Transport is how the gateway reaches the bridge.
	Transport TransportConfig `json:"transport"`
}

// Transport modes.
const (
	// ModeUnix (the default deployment): a unix socket only the gateway's
	// group can open; SO_PEERCRED confirms the peer is the gateway account.
	ModeUnix = "unix"
	// ModeTCP (the alternative): loopback TCP, every request proven by a
	// mutual credential (Trust).
	ModeTCP = "tcp"
)

// Trust strategies of the TCP transport.
const (
	TrustSharedSecret = "shared_secret"
	TrustMutualTLS    = "mutual_tls"
)

// TransportConfig selects the transport explicitly.
type TransportConfig struct {
	Mode string      `json:"mode"`
	Unix *UnixConfig `json:"unix,omitempty"`
	TCP  *TCPConfig  `json:"tcp,omitempty"`
}

// UnixConfig is the unix-socket transport.
type UnixConfig struct {
	// Path is the socket the bridge creates (mode 0660).
	Path string `json:"path"`
	// Group owns the socket (the gateway's group, e.g. caddy).
	Group string `json:"group"`
	// PeerUser is the only account whose connections are served.
	PeerUser string `json:"peer_user"`
}

// TCPConfig is the loopback TCP transport with its trust strategy.
type TCPConfig struct {
	Listen       string              `json:"listen"`
	Trust        string              `json:"trust"`
	SharedSecret *SharedSecretConfig `json:"shared_secret,omitempty"`
	MutualTLS    *MutualTLSConfig    `json:"mutual_tls,omitempty"`
}

// SharedSecretConfig names the file holding the gateway proof (systemd
// delivers it with LoadCredentialEncrypted from a secret:// reference).
type SharedSecretConfig struct {
	File string `json:"file"`
}

// MutualTLSConfig names the CA that signs the gateway's client
// certificate and the bridge's own certificate and key (files delivered
// by systemd credentials until the certificate module manages them).
type MutualTLSConfig struct {
	ClientCA string `json:"client_ca_file"`
	Cert     string `json:"cert_file"`
	Key      string `json:"key_file"`
}

var hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$`)
var nameRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// Parse strictly decodes a configuration: unknown fields, a missing
// transport mode or trust strategy, or a section that does not match the
// mode refuse to start. All problems are reported at once.
func Parse(b []byte) (Config, error) {
	var c Config
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("web config: %w", err)
	}
	if dec.More() {
		return c, errors.New("web config: trailing data")
	}
	return c, c.Validate()
}

// Validate reports every problem, each naming its field.
func (c Config) Validate() error {
	var errs []string
	bad := func(field, msg string) { errs = append(errs, fmt.Sprintf("field %q: %s", field, msg)) }
	abs := func(field, p string) {
		if p == "" || !filepath.IsAbs(p) || filepath.Clean(p) != p {
			bad(field, "want an absolute clean path")
		}
	}
	abs("socket", c.Socket)
	if len(c.AllowedHosts) == 0 {
		bad("allowed_hosts", "at least one host required")
	}
	for _, h := range c.AllowedHosts {
		if !hostRe.MatchString(h) {
			bad("allowed_hosts", fmt.Sprintf("%q is not a host name", h))
		}
	}
	t := c.Transport
	switch t.Mode {
	case ModeUnix:
		if t.TCP != nil {
			bad("transport.tcp", "set only with mode tcp")
		}
		if t.Unix == nil {
			bad("transport.unix", "required with mode unix")
			break
		}
		abs("transport.unix.path", t.Unix.Path)
		if !nameRe.MatchString(t.Unix.Group) {
			bad("transport.unix.group", "want a group name")
		}
		if !nameRe.MatchString(t.Unix.PeerUser) || t.Unix.PeerUser == "root" {
			bad("transport.unix.peer_user", "want a non-root user name")
		}
	case ModeTCP:
		if t.Unix != nil {
			bad("transport.unix", "set only with mode unix")
		}
		if t.TCP == nil {
			bad("transport.tcp", "required with mode tcp")
			break
		}
		if ap, err := netip.ParseAddrPort(t.TCP.Listen); err != nil || !ap.Addr().IsLoopback() {
			bad("transport.tcp.listen", "want a loopback address:port")
		}
		switch t.TCP.Trust {
		case TrustSharedSecret:
			if t.TCP.MutualTLS != nil {
				bad("transport.tcp.mutual_tls", "set only with trust mutual_tls")
			}
			if t.TCP.SharedSecret == nil {
				bad("transport.tcp.shared_secret", "required with trust shared_secret")
			} else {
				abs("transport.tcp.shared_secret.file", t.TCP.SharedSecret.File)
			}
		case TrustMutualTLS:
			if t.TCP.SharedSecret != nil {
				bad("transport.tcp.shared_secret", "set only with trust shared_secret")
			}
			if t.TCP.MutualTLS == nil {
				bad("transport.tcp.mutual_tls", "required with trust mutual_tls")
			} else {
				abs("transport.tcp.mutual_tls.client_ca_file", t.TCP.MutualTLS.ClientCA)
				abs("transport.tcp.mutual_tls.cert_file", t.TCP.MutualTLS.Cert)
				abs("transport.tcp.mutual_tls.key_file", t.TCP.MutualTLS.Key)
			}
		default:
			bad("transport.tcp.trust", "choose shared_secret or mutual_tls (no default)")
		}
	default:
		bad("transport.mode", "choose unix or tcp (no default)")
	}
	if len(errs) == 0 {
		return nil
	}
	sort.Strings(errs)
	return errors.New("web config (refusing to start): " + strings.Join(errs, "; "))
}
