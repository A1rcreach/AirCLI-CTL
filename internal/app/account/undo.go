package account

// The compensators for the undo steps this module records.

import (
	"context"
	"errors"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Undo kinds.
const (
	undoUserDelete   = "account.user_delete"  // payload: user name
	undoUserShell    = "account.user_shell"   // payload: userShell
	undoGroupDelete  = "account.group_delete" // payload: group name
	undoMemberRemove = "account.member_remove"
	undoMemberAdd    = "account.member_add"
)

type membership struct {
	Group string `json:"group"`
	User  string `json:"user"`
}

type userShell struct {
	User  string `json:"user"`
	Shell string `json:"shell"`
}

// RegisterCompensators registers the account undo kinds with j. Each is
// idempotent: it checks the live state first.
func (m *Module) RegisterCompensators(j *journal.Journal) {
	journal.Compensate(j, undoUserDelete, func(ctx context.Context, name string) error {
		if _, err := m.Directory.User(name); errors.Is(err, fault.NotFound) {
			return nil
		}
		return m.Users.DeleteUser(ctx, name)
	})
	journal.Compensate(j, undoUserShell, func(ctx context.Context, u userShell) error {
		return m.Users.SetShell(ctx, u.User, u.Shell)
	})
	journal.Compensate(j, undoGroupDelete, func(ctx context.Context, name string) error {
		if _, err := m.Directory.Group(name); errors.Is(err, fault.NotFound) {
			return nil
		}
		return m.Groups.DeleteGroup(ctx, name)
	})
	journal.Compensate(j, undoMemberRemove, func(ctx context.Context, ms membership) error {
		if !m.isMember(ms.Group, ms.User) {
			return nil
		}
		return m.Groups.RemoveMember(ctx, ms.Group, ms.User)
	})
	journal.Compensate(j, undoMemberAdd, func(ctx context.Context, ms membership) error {
		if m.isMember(ms.Group, ms.User) {
			return nil
		}
		return m.Groups.AddMember(ctx, ms.Group, ms.User)
	})
}
