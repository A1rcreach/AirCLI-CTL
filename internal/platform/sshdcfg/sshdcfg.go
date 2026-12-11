// Package sshdcfg validates and reads the OpenSSH server configuration.
package sshdcfg

import (
	"context"
	"fmt"
	"path"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/ports"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/sshd"
	"github.com/A1rcreach/AirCLI-CTL/internal/platform/execx"
)

// Sshd implements ports.Sshd.
type Sshd struct {
	Binary    string // /usr/sbin/sshd
	ConfigDir string // /etc/ssh/sshd_config.d
}

var _ ports.Sshd = (*Sshd)(nil)

// DropInPath is airctl's drop-in.
func (s *Sshd) DropInPath() string { return path.Join(s.ConfigDir, sshd.DropInName) }

// Test runs sshd -t.
func (s *Sshd) Test(ctx context.Context) error {
	if _, err := execx.Run(ctx, []string{s.Binary, "-t"}, execx.Options{Timeout: 30 * time.Second}); err != nil {
		return fmt.Errorf("sshd -t rejected the configuration: %w", err)
	}
	return nil
}

// Effective returns sshd -T output.
func (s *Sshd) Effective(ctx context.Context) (string, error) {
	res, err := execx.Run(ctx, []string{s.Binary, "-T"}, execx.Options{Timeout: 30 * time.Second})
	return string(res.Stdout), err
}
