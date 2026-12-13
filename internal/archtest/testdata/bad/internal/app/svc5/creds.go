package svc5

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Reveal opens a credential outside the link CA.
func Reveal(ctx context.Context, creds port.Creds, c []byte) ([]byte, error) {
	return creds.Open(ctx, c)
}
