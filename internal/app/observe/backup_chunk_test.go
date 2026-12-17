package observe_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/observe"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

func TestBackupStageChunkOver3MiBAndAbort(t *testing.T) {
	backups := "/aircreach/.airctl/backups/services"
	files := hostfake.NewFiles(backups)
	m := &observe.Module{Files: files, Host: observe.Host{ServiceBackups: backups}}
	var stageChunk module.Handler
	for _, d := range m.Ops() {
		if d.Op == api.OpStateBackupStageChunk {
			stageChunk = d.Handler
		}
	}
	if stageChunk == nil {
		t.Fatal("missing stage.chunk")
	}
	raw := make([]byte, 3<<20+256)
	for i := range raw {
		raw[i] = byte(i * 3)
	}
	sum := sha256.Sum256(raw)
	sha := hex.EncodeToString(sum[:])
	total := (len(raw) + api.ArchiveChunkBytes - 1) / api.ArchiveChunkBytes
	for i := 0; i < total; i++ {
		start := i * api.ArchiveChunkBytes
		end := start + api.ArchiveChunkBytes
		if end > len(raw) {
			end = len(raw)
		}
		p := &api.StateBackupStageChunkParams{
			Service: "svc", Archive: "big.tar.gz", Index: i, Total: total, Data: raw[start:end],
		}
		if i == 0 {
			p.RemapsJSON = []byte(`[{"run_as_user":"app","run_as_group":"app"}]`)
		}
		if i == total-1 {
			p.ContentSHA256 = sha
		}
		if _, err := stageChunk(&module.Call{Ctx: context.Background(), Params: p}); err != nil {
			t.Fatalf("chunk %d: %v", i, err)
		}
	}
	abs := path.Join(backups, "svc", "big.tar.gz")
	got, st, err := files.ReadFile(abs, int64(len(raw)+1))
	if err != nil || int(st.Size) != len(raw) || hex.EncodeToString(sha256Sum(got)) != sha {
		t.Fatalf("staged len=%d err=%v", len(got), err)
	}
	side, _, err := files.ReadFile(abs+".remaps.json", 1<<20)
	if err != nil || len(side) == 0 {
		t.Fatalf("sidecar %v", err)
	}

	files2 := hostfake.NewFiles(backups)
	m2 := &observe.Module{Files: files2, Host: observe.Host{ServiceBackups: backups}}
	var stage2 module.Handler
	for _, d := range m2.Ops() {
		if d.Op == api.OpStateBackupStageChunk {
			stage2 = d.Handler
		}
	}
	p0 := &api.StateBackupStageChunkParams{Service: "svc", Archive: "bad.tar.gz", Index: 0, Total: 1, Data: []byte("x"), ContentSHA256: "00"}
	if _, err := stage2(&module.Call{Ctx: context.Background(), Params: p0}); err == nil {
		t.Fatal("expected hash mismatch")
	}
	if ok, _ := files2.Exists(path.Join(backups, "svc", "bad.tar.gz")); ok {
		t.Fatal("final archive must not remain after failed hash")
	}
	if ok, _ := files2.Exists(path.Join(backups, "svc", ".bad.tar.gz.partial")); ok {
		t.Fatal("partial must be removed after failed hash")
	}
}

func sha256Sum(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}
