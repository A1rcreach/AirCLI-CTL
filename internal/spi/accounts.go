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

// SudoersNow reads unix seconds. Sudoers mutations call it while holding
// the sudoers lock so expiry decisions cannot race a clock advance that
// happened after the caller released an earlier snapshot.
type SudoersNow func() (int64, error)

// SudoersWitness names one isolated undo witness in the sudoers directory.
type SudoersWitness struct {
	Name  string
	Token string
}

// Sudoers manages the per-user sudoers drop-ins airctl owns.
//
// Every host.sudoers.put carries a unique Token persisted with its undo.
// A witness is the dotfile ".airctl-undo-<name>-<token>" in the same
// directory (sudo ignores names containing '.'). It exists only when this
// step, or the expiry sweep acting for an unfinished step, moved the live
// drop-in aside. Rollback treats the witness as the causal proof that this
// step changed disk.
type Sudoers interface {
	SudoersPath(name string) string
	// ListJITSudoers returns drop-in names of the form "jit-<user>" (the
	// argument to SudoersPath / RemoveSudoersIf).
	ListJITSudoers() ([]string, error)
	// CaptureSudoers reads a managed drop-in and its mode/owner under the
	// sudoers lock.
	CaptureSudoers(name string) (SudoersSnapshot, error)
	// RemoveSudoersIf serializes with all sudoers mutations, then acts only
	// when name is still present and drop reports true for the content read
	// under that serialization. When witnessToken returns keep=true, the
	// live file is atomically renamed to that token's witness; otherwise it
	// is removed. A witnessToken error leaves the live file untouched.
	// witnessToken may be nil, which removes rather than isolates.
	RemoveSudoersIf(name string, drop func(content []byte) bool, witnessToken func(content []byte) (token string, keep bool, err error)) (removed bool, err error)
	// ReplaceSudoersIfMatch validates content and installs it atomically
	// under the sudoers lock only when the live drop-in still matches
	// expected. On mismatch it leaves disk untouched and returns a
	// fault.Conflict error. If post-install validation fails while the lock
	// is still held, now is read under that lock and shouldRestoreBefore
	// decides whether the prior snapshot (content, mode, uid, gid) is
	// written back; otherwise the newly installed file is removed. Any
	// error during that recovery is joined into the returned error.
	ReplaceSudoersIfMatch(ctx context.Context, name string, expected SudoersExpect, content []byte, shouldRestoreBefore func(cur []byte, now int64) bool, now SudoersNow) error
	// ClearSudoersIfMatch isolates name into token's witness under the
	// sudoers lock only when the live drop-in still matches expected. On
	// mismatch it leaves disk untouched, creates no witness, and returns a
	// fault.Conflict error. When the live drop-in is already absent it
	// returns nil and creates no witness.
	ClearSudoersIfMatch(name string, expected SudoersExpect, token string) error
	// RevertSudoers undoes one step identified by token. now is read while
	// the sudoers lock is held.
	//
	// Replace (afterPresent): the step is recognized when the live content
	// still hashes to afterSHA256, or when the live file is absent, this
	// token's witness exists, and the after-state is an expired JIT
	// (afterExpiresAt > 0 && now >= afterExpiresAt). Otherwise the live
	// file is left alone and any witness of this token is removed.
	//
	// Clear (!afterPresent): only this token's witness proves the step
	// removed the drop-in. Without it the call is a no-op. With it, before
	// is restored only when the live file is still absent and
	// shouldRestoreBefore says the prior snapshot is still valid.
	RevertSudoers(name, token string, before SudoersSnapshot, shouldRestoreBefore func(before []byte, now int64) bool, afterPresent bool, afterSHA256 string, afterExpiresAt int64, now SudoersNow) error
	// ListSudoersWitnesses lists isolated undo witnesses.
	ListSudoersWitnesses() ([]SudoersWitness, error)
	// RemoveSudoersWitness deletes one witness. Missing is success.
	RemoveSudoersWitness(name, token string) error
}

// SudoersSnapshot is a managed drop-in as it was at capture time.
type SudoersSnapshot struct {
	Present bool
	Content []byte
	Mode    uint32
	UID     int
	GID     int
}

// SudoersExpect identifies the exact prior drop-in state required by a CAS
// mutation before touching disk.
type SudoersExpect struct {
	Present bool
	SHA256  string // required when Present is true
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
