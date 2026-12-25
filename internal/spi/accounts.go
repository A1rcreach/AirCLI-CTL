package spi

import "context"

// The host account ports are split by consumer: most modules only read
// the directory; only app/account and app/install change it.

// User is a host account as the account database holds it.
type User struct {
	Name  string
	UID   uint32
	GID   uint32
	Home  string
	Shell string
}

// Group is a host group.
type Group struct {
	Name    string
	GID     uint32
	Members []string
}

// Directory reads local users and groups.
type Directory interface {
	User(name string) (User, error)
	UserByUID(uid uint32) (User, error)
	Users() ([]User, error)
	Group(name string) (Group, error)
	Groups() ([]Group, error)
	GroupsOf(user string) ([]string, error)
}

// SudoObserver reports the two sudo sources of a user: membership of the
// sudo group, and an airctl sudoers drop-in.
type SudoObserver interface {
	InSudoGroup(user string) (bool, error)
	HasSudoers(user string) (bool, error)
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
	// ListJITSudoers returns drop-in names of the form "jit-<user>" (the
	// argument to SudoersPath / RemoveSudoers).
	ListJITSudoers() ([]string, error)
	// ReadSudoers reads a managed drop-in. present is false when it does not exist.
	ReadSudoers(name string) (content []byte, present bool, err error)
	// RemoveSudoersIf serializes with WriteSudoers and RemoveSudoers, then
	// removes name only when it is still present and drop reports true for
	// the content read under that serialization.
	RemoveSudoersIf(name string, drop func(content []byte) bool) (removed bool, err error)
	// ReplaceSudoers captures the prior drop-in and installs content under
	// one hold of the sudoers lock, so an expiry sweep cannot delete between
	// the snapshot and the write. The returned snapshot is the exact prior
	// state for journal compensation.
	ReplaceSudoers(ctx context.Context, name string, content []byte) (before SudoersSnapshot, err error)
	// ClearSudoers captures the prior drop-in and removes it under one hold
	// of the sudoers lock (missing is fine).
	ClearSudoers(name string) (before SudoersSnapshot, err error)
	// RevertSudoers undoes a ReplaceSudoers/ClearSudoers when the live
	// drop-in still matches the after-state the step caused (afterPresent /
	// afterSHA256), or when that after-state was an expired JIT that the
	// expiry sweep already removed (afterExpiresAt > 0 && now >= afterExpiresAt
	// and the file is absent). When restoreBefore is false the drop-in is
	// removed instead of restoring (prior snapshot already expired). Does
	// not overwrite a later grant whose content differs from after.
	RevertSudoers(name string, before SudoersSnapshot, restoreBefore bool, afterPresent bool, afterSHA256 string, afterExpiresAt int64, now int64) error
}

// SudoersSnapshot is a managed drop-in as it was at capture time.
type SudoersSnapshot struct {
	Present bool
	Content []byte
	Mode    uint32
	UID     int
	GID     int
}

// Accounts is everything the host account adapter implements; only the
// composition root holds it and hands each module the parts it uses.
type Accounts interface {
	Directory
	SudoObserver
	UserAdmin
	GroupAdmin
	Sudoers
}
