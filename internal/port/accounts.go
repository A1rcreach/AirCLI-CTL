package port

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
)

// Accounts reads and changes local users and groups.
type Accounts interface {
	User(name string) (account.User, error)
	UserByUID(uid uint32) (account.User, error)
	Users() ([]account.User, error)
	Group(name string) (account.Group, error)
	Groups() ([]account.Group, error)
	GroupsOf(user string) ([]string, error)
	CreateUser(ctx context.Context, name string) error
	// CreateSystemUser creates a service account: system uid, primary
	// group of the same name, nologin shell, no home directory.
	CreateSystemUser(ctx context.Context, name string) error
	DeleteUser(ctx context.Context, name string) error
	SetShell(ctx context.Context, name, shell string) error
	CreateGroup(ctx context.Context, name string) error
	DeleteGroup(ctx context.Context, name string) error
	AddMember(ctx context.Context, group, user string) error
	RemoveMember(ctx context.Context, group, user string) error
	SudoersPath(name string) string
	ReadSudoers(name string) ([]byte, bool, error)
	WriteSudoers(ctx context.Context, name string, content []byte) error
	RemoveSudoers(name string) error
}
