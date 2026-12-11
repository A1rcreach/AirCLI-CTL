package service

// The compensators for the undo steps this module records; the journal
// replays them by kind and knows nothing of services.

import (
	"context"
	"errors"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Undo kinds, run through the service's backend.
const (
	undoArtifact = "service.artifact_restore" // Unit ← Backup (Backup=="" → remove airctl's artifact)
	undoStop     = "service.stop"
	undoStart    = "service.start"
	undoRestart  = "service.restart"
	undoEnable   = "service.enable"
	undoDisable  = "service.disable"
)

// target names the unit a step acts on and the backend that drives it.
type target struct {
	Backend svc.BackendKind `json:"backend"`
	Unit    string          `json:"unit"`
}

// artifactBackup is the payload of undoArtifact.
type artifactBackup struct {
	target
	Backup string `json:"backup,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

// step is an undo step run through the service's backend.
func step(kind string, s svc.Spec) journal.Step {
	return journal.NewStep(kind, target{Backend: s.Backend, Unit: s.Unit.Name})
}

// backupArtifact keeps a copy of a service artifact (the body the backend
// uses now) and returns the step that reinstalls it. A nil body means
// "no airctl artifact": the step removes it.
func backupArtifact(op *journal.Op, backend svc.BackendKind, name string, body []byte) (journal.Step, error) {
	b := artifactBackup{target: target{Backend: backend, Unit: name}}
	if body != nil {
		p, err := op.SaveBackup(name, body)
		if err != nil {
			return journal.Step{}, err
		}
		b.Backup, b.SHA256 = p, journal.Digest(body)
	}
	return journal.NewStep(undoArtifact, b), nil
}

// RegisterCompensators registers the service undo kinds with j.
func (m *Module) RegisterCompensators(j *journal.Journal) {
	journal.Compensate(j, undoArtifact, func(ctx context.Context, a artifactBackup) error {
		b, err := m.Backends.For(a.Backend)
		if err != nil {
			return err
		}
		if a.Backup == "" {
			return b.Remove(ctx, a.Unit)
		}
		body, err := j.ReadBackup(a.Backup, a.SHA256)
		if err != nil {
			return err
		}
		return b.Install(ctx, port.Artifact{Name: a.Unit, Body: body, Digest: svc.TextDigest(body)})
	})
	run := func(kind string, fn func(ctx context.Context, b port.Backend, unit string) error, absentOK bool) {
		journal.Compensate(j, kind, func(ctx context.Context, t target) error {
			b, err := m.Backends.For(t.Backend)
			if err != nil {
				return err
			}
			err = fn(ctx, b, t.Unit)
			if absentOK && errors.Is(err, fault.NotFound) {
				return nil
			}
			return err
		})
	}
	run(undoStop, func(ctx context.Context, b port.Backend, u string) error { _, err := b.Stop(ctx, u); return err }, true)
	run(undoStart, func(ctx context.Context, b port.Backend, u string) error { _, err := b.Start(ctx, u); return err }, false)
	run(undoRestart, func(ctx context.Context, b port.Backend, u string) error { _, err := b.Restart(ctx, u); return err }, false)
	run(undoEnable, func(ctx context.Context, b port.Backend, u string) error { return b.SetEnabled(ctx, u, true) }, false)
	run(undoDisable, func(ctx context.Context, b port.Backend, u string) error { return b.SetEnabled(ctx, u, false) }, true)
}
