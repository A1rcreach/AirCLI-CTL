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
	Backends port.Backends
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
	case ArtifactRestore, ServiceStop, ServiceStart, ServiceRestart, ServiceEnable, ServiceDisable:
		return e.service(ctx, s)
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

func (e *Undoer) service(ctx context.Context, s Step) error {
	b, err := e.Backends.For(service.BackendKind(s.Backend))
	if err != nil {
		return err
	}
	switch s.Kind {
	case ArtifactRestore:
		if s.Backup == "" {
			return b.Remove(ctx, s.Unit)
		}
		body, _, err := e.Files.ReadFile(s.Backup, maxBackup)
		if err != nil {
			return err
		}
		if s.SHA256 != "" && service.TextDigest(body) != s.SHA256 {
			return fmt.Errorf("backup %s does not match its recorded sha256", s.Backup)
		}
		return b.Install(ctx, port.Artifact{Name: s.Unit, Body: body, Digest: service.TextDigest(body)})
	case ServiceStop:
		_, err = b.Stop(ctx, s.Unit)
	case ServiceStart:
		_, err = b.Start(ctx, s.Unit)
	case ServiceRestart:
		_, err = b.Restart(ctx, s.Unit)
	case ServiceEnable:
		err = b.SetEnabled(ctx, s.Unit, true)
	case ServiceDisable:
		err = b.SetEnabled(ctx, s.Unit, false)
	}
	if errors.Is(err, port.ErrNotFound) && (s.Kind == ServiceStop || s.Kind == ServiceDisable) {
		return nil
	}
	return err
}
