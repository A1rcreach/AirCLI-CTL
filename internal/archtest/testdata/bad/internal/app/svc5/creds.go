package svc5

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// Reveal opens a credential outside the link CA.
func Reveal(ctx context.Context, creds spi.Creds, c []byte) ([]byte, error) {
	return creds.Open(ctx, c)
}
