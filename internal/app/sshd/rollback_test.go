package sshd

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	dsshd "github.com/A1rcreach/AirCLI-CTL/internal/sshdconf"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/teststore"
)

type fakeSshd struct {
	path    string
	testErr error
}

func (f fakeSshd) DropInPath() string                        { return f.path }
func (f fakeSshd) Effective(context.Context) (string, error) { return "", nil }
func (f fakeSshd) Test(context.Context) error                { return f.testErr }

type recordingUnits struct {
	spi.UnitControl
	files         *hostfake.Files
	dropInPath    string
	active        bool
	statusErr     error
	reloadErr     error
	reloadCount   int
	contentAtLoad string
}

func (u *recordingUnits) Status(context.Context, string) (spi.UnitStatus, error) {
	if u.statusErr != nil {
		return spi.UnitStatus{}, u.statusErr
	}
	state := "inactive"
	if u.active {
		state = "active"
	}
	return spi.UnitStatus{LoadState: "loaded", ActiveState: state}, nil
}

func (u *recordingUnits) ReloadOrRestart(context.Context, string) (spi.JobResult, error) {
	u.reloadCount++
	if b, _, err := u.files.ReadFile(u.dropInPath, 64<<10); err == nil {
		u.contentAtLoad = string(b)
	}
	if u.reloadErr != nil {
		return spi.JobResult(""), u.reloadErr
	}
	return spi.JobResult("done"), nil
}

func TestRollbackRestoresDropInBeforeReloadAndSurfacesError(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dropIn := "/etc/ssh/sshd_config.d/90-airctl.conf"
	oldContent := "PasswordAuthentication yes\n"
	newContent := dsshd.Render(map[string]string{"passwordauthentication": "no"})
	payload, _ := json.Marshal(api.SshdFragment{Content: newContent})
	step := api.Step{Intent: api.IntentSshdFragment, Target: dsshd.DropInName, Payload: payload}

	t.Run("active sshd is reloaded after file restore on abort", func(t *testing.T) {
		t.Parallel()
		fs := hostfake.NewFiles("/etc/ssh/sshd_config.d", "/var/lib/airctl/backups")
		if err := fs.WriteFile(dropIn, []byte(oldContent), 0o644, 0, 0); err != nil {
			t.Fatal(err)
		}
		units := &recordingUnits{files: fs, dropInPath: dropIn, active: true}
		m := &Module{Sshd: fakeSshd{path: dropIn}, Files: fs, Units: units, Unit: "ssh.service"}
		j := journal.New(teststore.Open(t, filepath.Join(t.TempDir(), "airctl.db")), fs, "/var/lib/airctl/backups", clock.System{}, ids.Random{Clock: clock.System{}})
		j.Recoverer("plan.apply", journal.Recoverer{})
		m.RegisterCompensators(j)
		sc := journal.NewScope(j, func(port.Tx) struct{} { return struct{}{} })

		op, err := sc.Begin(ctx, "plan.apply", "sshd", 0, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.Run(ctx, op, step); err != nil {
			t.Fatalf("Run: %v", err)
		}
		if units.reloadCount != 1 {
			t.Fatalf("expected 1 reload during Run, got %d", units.reloadCount)
		}
		abortErr := op.Abort(ctx, errors.New("later step failed"))
		if abortErr == nil {
			t.Fatal("expected abort error")
		}
		if units.reloadCount != 2 {
			t.Fatalf("expected reload compensator to run on Abort, reloadCount=%d", units.reloadCount)
		}
		if units.contentAtLoad != oldContent {
			t.Fatalf("expected drop-in restored BEFORE reload: got %q, want %q", units.contentAtLoad, oldContent)
		}
	})

	t.Run("reload failure on rollback is not swallowed", func(t *testing.T) {
		t.Parallel()
		fs := hostfake.NewFiles("/etc/ssh/sshd_config.d", "/var/lib/airctl/backups")
		if err := fs.WriteFile(dropIn, []byte(oldContent), 0o644, 0, 0); err != nil {
			t.Fatal(err)
		}
		reloadBoom := errors.New("dbus reload failed")
		units := &recordingUnits{files: fs, dropInPath: dropIn, active: true}
		m := &Module{Sshd: fakeSshd{path: dropIn}, Files: fs, Units: units, Unit: "ssh.service"}
		j := journal.New(teststore.Open(t, filepath.Join(t.TempDir(), "airctl.db")), fs, "/var/lib/airctl/backups", clock.System{}, ids.Random{Clock: clock.System{}})
		j.Recoverer("plan.apply", journal.Recoverer{})
		m.RegisterCompensators(j)
		sc := journal.NewScope(j, func(port.Tx) struct{} { return struct{}{} })

		op, err := sc.Begin(ctx, "plan.apply", "sshd", 0, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.Run(ctx, op, step); err != nil {
			t.Fatalf("Run: %v", err)
		}
		units.reloadErr = reloadBoom
		err = op.Abort(ctx, errors.New("later step failed"))
		if !errors.Is(err, reloadBoom) {
			t.Fatalf("expected reload error %v to be surfaced, got %v", reloadBoom, err)
		}
		got, err := sc.Get(ctx, op.ID())
		if err != nil {
			t.Fatal(err)
		}
		if journal.State(got.State) != journal.RollbackFailed {
			t.Fatalf("expected RollbackFailed, got %s", got.State)
		}
	})

	t.Run("inactive sshd reload compensator is idempotent no-op", func(t *testing.T) {
		t.Parallel()
		fs := hostfake.NewFiles("/etc/ssh/sshd_config.d", "/var/lib/airctl/backups")
		if err := fs.WriteFile(dropIn, []byte(oldContent), 0o644, 0, 0); err != nil {
			t.Fatal(err)
		}
		units := &recordingUnits{files: fs, dropInPath: dropIn, active: false}
		m := &Module{Sshd: fakeSshd{path: dropIn}, Files: fs, Units: units, Unit: "ssh.service"}
		j := journal.New(teststore.Open(t, filepath.Join(t.TempDir(), "airctl.db")), fs, "/var/lib/airctl/backups", clock.System{}, ids.Random{Clock: clock.System{}})
		j.Recoverer("plan.apply", journal.Recoverer{})
		m.RegisterCompensators(j)
		sc := journal.NewScope(j, func(port.Tx) struct{} { return struct{}{} })

		op, err := sc.Begin(ctx, "plan.apply", "sshd", 0, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.Run(ctx, op, step); err != nil {
			t.Fatalf("Run: %v", err)
		}
		cause := errors.New("abort")
		err = op.Abort(ctx, cause)
		if !errors.Is(err, cause) {
			t.Fatalf("expected cause %v, got %v", cause, err)
		}
		if units.reloadCount != 0 {
			t.Fatalf("expected 0 reloads for inactive sshd, got %d", units.reloadCount)
		}
	})
}
