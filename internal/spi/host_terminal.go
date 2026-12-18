package spi

import (
	"context"
	"io"
)

// HostTerminal opens a controlled pseudo-terminal session for a host user.
// Used with time-bounded JIT privilege grants and closed on TTL expiry or
// WebSocket disconnect.
type HostTerminal interface {
	OpenPTY(ctx context.Context, user string, cols, rows int) (PTYStream, error)
}

// PTYStream is an active pseudo-terminal stream supporting window resize.
type PTYStream interface {
	io.ReadWriteCloser
	Resize(cols, rows int) error
}
