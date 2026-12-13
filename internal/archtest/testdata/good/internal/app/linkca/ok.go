package linkca

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// Key opens the link CA key: the one allowed opener.
func Key(ctx context.Context, creds spi.Creds, c []byte) ([]byte, error) {
	return creds.Open(ctx, c)
}
