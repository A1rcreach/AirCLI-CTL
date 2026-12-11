package journal

// This file executes undo steps over the ports.

import (
	"context"
	"errors"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Undoer implements Effects over the ports.
type Undoer struct {
	Units    port.Units
	Files    port.Files
	Accounts port.Accounts
	Dropped  port.Dropped
}

var _ Effects = (*Undoer)(nil)

const maxBackup = 16 << 20

// Undo executes one step. Steps are idempotent: re-running after a crash
// during recovery converges to the same state.
func (e *Undoer) Undo(ctx context.Context, s Step) error {
	switch s.Kind {
	case RestoreFile:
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
	case RemoveFile:
		return e.Files.Remove(s.Path)
	case RemoveDirs:
		for _, p := range s.Paths {
			if err := e.Files.RemoveEmptyDir(p); err != nil {
				return err
			}
		}
		return nil
	case UnitsReload:
		return e.Units.Reload(ctx)
	case UnitStop:
		_, err := e.Units.Stop(ctx, s.Unit)
		if errors.Is(err, port.ErrNotFound) {
			return nil
		}
		return err
	case UnitStart:
		_, err := e.Units.Start(ctx, s.Unit)
		return err
	case UnitEnable:
		return e.Units.Enable(ctx, s.Unit)
	case UnitDisable:
		err := e.Units.Disable(ctx, s.Unit)
		if errors.Is(err, port.ErrNotFound) {
			return nil
		}
		return err
	case UserDelete:
		if _, err := e.Accounts.User(s.Name); errors.Is(err, port.ErrNotFound) {
			return nil
		}
		return e.Accounts.DeleteUser(ctx, s.Name)
	case UserShell:
		return e.Accounts.SetShell(ctx, s.Name, s.Shell)
	case GroupDelete:
		if _, err := e.Accounts.Group(s.Name); errors.Is(err, port.ErrNotFound) {
			return nil
		}
		return e.Accounts.DeleteGroup(ctx, s.Name)
	case MemberRemove:
		if !e.member(s.Group, s.Name) {
			return nil
		}
		return e.Accounts.RemoveMember(ctx, s.Group, s.Name)
	case MemberAdd:
		if e.member(s.Group, s.Name) {
			return nil
		}
		return e.Accounts.AddMember(ctx, s.Group, s.Name)
	case KeysRestore:
		content := ""
		if s.Backup != "" {
			b, _, err := e.Files.ReadFile(s.Backup, maxBackup)
			if err != nil {
				return err
			}
			content = string(b)
		}
		return e.Dropped.WriteKeys(ctx, port.Cred{UID: uint32(s.UID), GID: uint32(s.GID)}, s.Home, content)
	}
	return fmt.Errorf("unknown undo step %q", s.Kind)
}

func (e *Undoer) member(group, user string) bool {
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
