package port

import (
	"context"
)

// Packages reports Debian package state.
type Packages interface {
	Installed(ctx context.Context, pkg string) (bool, error)
}

// Sshd validates and reads sshd configuration.
type Sshd interface {
	DropInPath() string
	Test(ctx context.Context) error
	Effective(ctx context.Context) (string, error)
}

// KeyGen generates key pairs.
type KeyGen interface {
	Generate(ctx context.Context, privPath, comment string) (pub string, err error)
}
