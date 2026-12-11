// Package effects executes journal undo steps over the platform ports.
package effects

import (
	"context"
	"errors"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/ports"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
)

// Effects implements journal.Effects.
type Effects struct {
	Units    ports.Units
	Files    ports.Files
	Accounts ports.Accounts
	Dropped  ports.Dropped
}

var _ journal.Effects = (*Effects)(nil)

const maxBackup = 16 << 20

// Undo executes one step. Steps are idempotent: re-running after a crash
// during recovery converges to the same state.
func (e *Effects) Undo(ctx context.Context, s journal.Step) error {
	switch s.Kind {
	case journal.RestoreFile:
		if s.Backup == "" {
			return e.Files.Remove(s.Path)
		}
		b, _, err := e.Files.ReadFile(s.Backup, maxBackup)
		if err != nil {
			return err
		}
		if s.SHA256 != "" && service.TextDigest(b) != s.SHA256 {
			return fmt.Errorf("backup %s does not match its recorded sha256", s.Backup)
		}
		return e.Files.WriteFile(s.Path, b, s.Mode, s.UID, s.GID)
	case journal.RemoveFile:
		return e.Files.Remove(s.Path)
	case journal.RemoveDirs:
		for _, p := range s.Paths {
			if err := e.Files.RemoveEmptyDir(p); err != nil {
				return err
			}
		}
		return nil
	case journal.UnitsReload:
		return e.Units.Reload(ctx)
	case journal.UnitStop:
		_, err := e.Units.Stop(ctx, s.Unit)
		if errors.Is(err, ports.ErrNotFound) {
			return nil
		}
		return err
	case journal.UnitStart:
		_, err := e.Units.Start(ctx, s.Unit)
		return err
	case journal.UnitEnable:
		return e.Units.Enable(ctx, s.Unit)
	case journal.UnitDisable:
		err := e.Units.Disable(ctx, s.Unit)
		if errors.Is(err, ports.ErrNotFound) {
			return nil
		}
		return err
	case journal.UserDelete:
		if _, err := e.Accounts.User(s.Name); errors.Is(err, ports.ErrNotFound) {
			return nil
		}
		return e.Accounts.DeleteUser(ctx, s.Name)
	case journal.UserShell:
		return e.Accounts.SetShell(ctx, s.Name, s.Shell)
	case journal.GroupDelete:
		if _, err := e.Accounts.Group(s.Name); errors.Is(err, ports.ErrNotFound) {
			return nil
		}
		return e.Accounts.DeleteGroup(ctx, s.Name)
	case journal.MemberRemove:
		if !e.member(s.Group, s.Name) {
			return nil
		}
		return e.Accounts.RemoveMember(ctx, s.Group, s.Name)
	case journal.MemberAdd:
		if e.member(s.Group, s.Name) {
			return nil
		}
		return e.Accounts.AddMember(ctx, s.Group, s.Name)
	case journal.KeysRestore:
		content := ""
		if s.Backup != "" {
			b, _, err := e.Files.ReadFile(s.Backup, maxBackup)
			if err != nil {
				return err
			}
			content = string(b)
		}
		return e.Dropped.WriteKeys(ctx, ports.Cred{Uid: uint32(s.UID), Gid: uint32(s.GID)}, s.Home, content)
	}
	return fmt.Errorf("unknown undo step %q", s.Kind)
}

func (e *Effects) member(group, user string) bool {
	g, err := e.Accounts.Group(group)
	if err != nil {
		return false
	}
	for _, m := range g.Members {
		if m == user {
			return true
		}
	}
	return false
}
