package cli

import (
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/keyring"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/tlsbundle"
	"github.com/spf13/cobra"
)

// ViaRemote is the channel of a remote CLI's requests.
const ViaRemote = "cli-remote"

// remote is how this CLI reaches a CTL service on another host: its
// remote CLI entry, the credential that admits the connection and the
// file holding the session token of the account signed in with "identity
// login". The credential is the shared link key file (the entry is on
// loopback, reached through an SSH tunnel) or, with certFile, mutual TLS:
// the certificate the link CA issued (certificate, then CA certificate)
// and the private key that never left this host. Key files are the
// caller's, mode 0600.
type remote struct {
	addr, keyFile, certFile, sessionFile string
}

func (r remote) on() bool { return r.addr != "" }

// defaultSessionFile is ~/.config/airctl/session.
func defaultSessionFile() string {
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "airctl", "session")
	}
	return ""
}

// dial connects to the remote entry: mutual TLS with a certificate, or
// the current version of the link key in the first frame.
func (r remote) dial() (*apiclient.Client, error) {
	if r.keyFile == "" {
		return nil, usagef("--remote needs --link-key (or AIRCTL_LINK_KEY)")
	}
	if r.certFile != "" {
		return r.dialTLS()
	}
	// the client only presents the current version: the grace period
	// (the only use of the clock) is the daemon's
	ring, err := keyring.Open(r.keyFile, keyring.Policy{UID: uint32(os.Getuid()), GID: -1, Mode: 0o600}, func() time.Time { return time.Time{} })
	if err != nil {
		return nil, err
	}
	c, err := net.DialTimeout("tcp", r.addr, 5*time.Second)
	if err != nil {
		return nil, &apiclient.UnavailableError{Err: err}
	}
	k := ring.Current()
	if err := api.WriteFrame(c, api.LinkHello{Version: k.Version, Proof: keyring.Proof(k)}); err != nil {
		c.Close()
		return nil, &apiclient.UnavailableError{Err: err}
	}
	return apiclient.Wrap(c), nil
}

// token reads the stored session token ("" if none).
func (r remote) token() string {
	b, err := os.ReadFile(r.sessionFile)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// socketFor picks the local socket of a request: --socket if given;
// root's machine-side (daemon) operations go straight to the daemon's
// api.sock; everything else (and every request of other users) goes to
// the CTL service's ctl.sock, which authorizes it and forwards daemon
// operations over its link.
func (e *env) socketFor(op api.Op) string {
	switch {
	case e.socket != "":
		return e.socket
	case os.Geteuid() == 0 && !op.Control():
		return apiclient.DefaultSocket
	default:
		return apiclient.CTLSocket
	}
}

// connect returns a connection and the envelope of a request: the local
// socket with no envelope, or the remote listener with the session token.
func (e *env) connect(op api.Op, withToken bool) (*apiclient.Client, apiclient.Envelope, error) {
	if !e.remote.on() {
		c, err := apiclient.Dial(e.socketFor(op))
		return c, apiclient.Envelope{}, err
	}
	c, err := e.remote.dial()
	env := apiclient.Envelope{Via: ViaRemote}
	if withToken {
		env.Token = e.remote.token()
		if env.Token == "" && c != nil {
			c.Close()
			return nil, env, usagef("not signed in on %s: run airctl identity login ACCOUNT --remote %s", e.remote.addr, e.remote.addr)
		}
	}
	return c, env, err
}

// login signs an account in on the CTL service's remote CLI entry and stores the session
// token (mode 0600); the token itself is never printed.
func (e *env) login() *cobra.Command {
	var code string
	var fromStdin bool
	c := &cobra.Command{Use: "login ACCOUNT", Short: "sign an account in on a remote CTL service (--remote) and keep its session token", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			if !e.remote.on() {
				return usagef("login is for a remote CTL service (--remote); the local CLI is identified by its uid")
			}
			pw, err := e.readSecret(fromStdin)
			if err != nil {
				return err
			}
			conn, env, err := e.connect(api.OpIdentityLogin, false)
			if err != nil {
				return err
			}
			defer conn.Close()
			var r api.LoginResult
			if err := conn.CallAs(env, api.OpIdentityLogin, api.LoginParams{User: a[0], Password: string(pw), TOTP: code}, &r); err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(e.remote.sessionFile), 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(e.remote.sessionFile, []byte(r.Token+"\n"), 0o600); err != nil {
				return err
			}
			fmt.Fprintf(e.out, "signed in as %s until %s\n", r.User, time.Unix(r.ExpiresAt, 0).UTC().Format(time.RFC3339))
			return nil
		}}
	c.Flags().StringVar(&code, "totp", "", "current TOTP code (accounts with a second factor)")
	c.Flags().BoolVar(&fromStdin, "from-stdin", false, "read the password from stdin")
	return c
}

// logout ends the remote session and deletes the stored token.
func (e *env) logout() *cobra.Command {
	return &cobra.Command{Use: "logout", Short: "end the remote session (--remote) and forget its token", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if !e.remote.on() {
				return usagef("logout is for a remote CTL service (--remote)")
			}
			tok := e.remote.token()
			if tok == "" {
				return usagef("not signed in")
			}
			conn, env, err := e.connect(api.OpIdentityLogout, false)
			if err != nil {
				return err
			}
			defer conn.Close()
			if err := conn.CallAs(env, api.OpIdentityLogout, api.LogoutParams{Token: tok}, nil); err != nil {
				return err
			}
			if err := os.Remove(e.remote.sessionFile); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			fmt.Fprintln(e.out, "signed out")
			return nil
		}}
}

// dialTLS connects with mutual TLS 1.3 and verifies the entry by its
// name (api.RemoteServerName) against the CA in the certificate file.
func (r remote) dialTLS() (*apiclient.Client, error) {
	der, err := readOwnKey(r.keyFile)
	if err != nil {
		return nil, err
	}
	certs, err := os.ReadFile(r.certFile)
	if err != nil {
		clear(der)
		return nil, err
	}
	bundle := append(certs, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})...)
	clear(der)
	cfg, err := tlsbundle.ClientConfig(bundle, api.RemoteServerName)
	clear(bundle)
	if err != nil {
		return nil, fmt.Errorf("--link-cert %s with --link-key: %w", r.certFile, err)
	}
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", r.addr, cfg)
	if err != nil {
		return nil, &apiclient.UnavailableError{Err: err}
	}
	return apiclient.Wrap(c), nil
}
