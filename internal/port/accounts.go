package port

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
)

// The host account ports are split by consumer: most modules only read
// the directory; only app/account and app/install change it.

// Directory reads local users and groups.
type Directory interface {
	User(name string) (account.User, error)
	UserByUID(uid uint32) (account.User, error)
	Users() ([]account.User, error)
	Group(name string) (account.Group, error)
	Groups() ([]account.Group, error)
	GroupsOf(user string) ([]string, error)
}

// UserAdmin creates, changes and deletes local users.
type UserAdmin interface {
	CreateUser(ctx context.Context, name string) error
	// CreateSystemUser creates a service account: system uid, primary
	// group of the same name, nologin shell, no home directory.
	CreateSystemUser(ctx context.Context, name string) error
	DeleteUser(ctx context.Context, name string) error
	SetShell(ctx context.Context, name, shell string) error
}

// GroupAdmin creates and deletes local groups and changes membership.
type GroupAdmin interface {
	CreateGroup(ctx context.Context, name string) error
	DeleteGroup(ctx context.Context, name string) error
	AddMember(ctx context.Context, group, user string) error
	RemoveMember(ctx context.Context, group, user string) error
}

// Sudoers manages the per-user sudoers drop-ins airctl owns.
type Sudoers interface {
	SudoersPath(name string) string
	WriteSudoers(ctx context.Context, name string, content []byte) error
	RemoveSudoers(name string) error
}

// Accounts is everything the host account adapter implements; only the
// composition root holds it and hands each module the parts it uses.
type Accounts interface {
	Directory
	UserAdmin
	GroupAdmin
	Sudoers
}
