package observe_test

import (
	"context"
	"path"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/observe"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

func TestBackupReadAndStage(t *testing.T) {
	backups := "/aircreach/.airctl/backups/services"
	files := hostfake.NewFiles(backups)
	m := &observe.Module{
		Files: files,
		Host:  observe.Host{ServiceBackups: backups, OpsGroup: ""},
	}
	var stage, read module.Handler
	for _, d := range m.Ops() {
		switch d.Op {
		case api.OpStateBackupStage:
			if d.Meta.Mode != access.ModeInternal || !d.Effect.Write() {
				t.Fatalf("stage op class/effect %+v", d)
			}
			stage = d.Handler
		case api.OpStateBackupRead:
			read = d.Handler
		}
	}
	if stage == nil || read == nil {
		t.Fatal("backup handlers missing")
	}
	raw := []byte("archive-bytes-for-test")
	if _, err := stage(&module.Call{
		Ctx:    context.Background(),
		Params: &api.StateBackupStageParams{Service: "svc", Archive: "svc-1.tar.gz", Data: raw},
	}); err != nil {
		t.Fatal(err)
	}
	abs := path.Join(backups, "svc", "svc-1.tar.gz")
	got, _, err := files.ReadFile(abs, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(raw) {
		t.Fatalf("staged %q", got)
	}
	out, err := read(&module.Call{
		Ctx:    context.Background(),
		Params: &api.StateBackupReadParams{Service: "svc", Archive: "svc-1.tar.gz"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(out.(api.StateBackupReadResult).Data) != string(raw) {
		t.Fatalf("read %+v", out)
	}
}
