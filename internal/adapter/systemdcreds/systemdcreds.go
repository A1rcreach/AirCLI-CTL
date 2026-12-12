// Package systemdcreds encrypts secrets with systemd-creds. The argv is fixed;
// plaintext only travels on the tool's stdin, ciphertext on its stdout,
// and the child gets no environment beyond the default.
package systemdcreds

import (
	"context"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/execx"
)

// SystemdCreds implements port.Creds.
type SystemdCreds struct {
	Binary string // /usr/bin/systemd-creds
}

var (
	_ port.Creds    = (*SystemdCreds)(nil)
	_ port.Unsealer = (*SystemdCreds)(nil)
)

// The embedded credential name is left empty: one secret may be bound
// under different credential names by different services, and systemd
// checks a non-empty embedded name against the unit's credential id.
const keyMode = "host"

// Encrypt implements port.Creds.
func (c *SystemdCreds) Encrypt(ctx context.Context, plaintext []byte) ([]byte, error) {
	res, err := execx.Run(ctx, []string{c.Binary, "encrypt", "--name=", "--with-key=" + keyMode, "-", "-"},
		execx.Options{Stdin: plaintext, Timeout: time.Minute})
	if err != nil {
		return nil, err
	}
	return res.Stdout, nil
}

// Check implements port.Creds: the decrypted value goes to a sink that
// keeps only its length.
func (c *SystemdCreds) Check(ctx context.Context, ciphertext []byte) error {
	var n sink
	_, err := execx.Run(ctx, []string{c.Binary, "decrypt", "--name=", "-", "-"},
		execx.Options{Stdin: ciphertext, Stdout: &n, Timeout: time.Minute})
	if err == nil && n == 0 {
		return &execx.Error{Argv: []string{c.Binary}, Code: -1, Stderr: "credential decrypted to nothing"}
	}
	return err
}

// Unseal implements port.Unsealer: the plaintext comes back on stdout
// (only for the daemon's own OIDC signing keys).
func (c *SystemdCreds) Unseal(ctx context.Context, ciphertext []byte) ([]byte, error) {
	res, err := execx.Run(ctx, []string{c.Binary, "decrypt", "--name=", "-", "-"},
		execx.Options{Stdin: ciphertext, Timeout: time.Minute})
	if err != nil {
		return nil, err
	}
	return res.Stdout, nil
}

// KeyMode implements port.Creds.
func (c *SystemdCreds) KeyMode() string { return keyMode }

type sink int

func (s *sink) Write(p []byte) (int, error) {
	*s += sink(len(p))
	clear(p)
	return len(p), nil
}
