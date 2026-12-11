// Package keygen generates SSH key pairs with ssh-keygen.
package keygen

import (
	"context"
	"os"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/ports"
	"github.com/A1rcreach/AirCLI-CTL/internal/platform/execx"
)

// SSHKeygen implements ports.KeyGen.
type SSHKeygen struct{ Binary string }

var _ ports.KeyGen = (*SSHKeygen)(nil)

// Generate writes an ed25519 key pair at privPath(.pub) and returns the public key.
func (k *SSHKeygen) Generate(ctx context.Context, privPath, comment string) (string, error) {
	if _, err := execx.Run(ctx, []string{k.Binary, "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", privPath}, execx.Options{Timeout: time.Minute}); err != nil {
		return "", err
	}
	b, err := os.ReadFile(privPath + ".pub")
	return strings.TrimSpace(string(b)), err
}
