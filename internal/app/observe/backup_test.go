package observe

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

type fakeTarFiles struct {
	spi.Files
	lastRoots []string
	lastPaths []string
	restored  []byte
}

func (f *fakeTarFiles) StreamTar(_ context.Context, allowedRoots []string, paths []string, w io.Writer) error {
	f.lastRoots = append([]string(nil), allowedRoots...)
	f.lastPaths = append([]string(nil), paths...)
	for _, p := range paths {
		clean := filepath.Clean(p)
		allowed := false
		for _, r := range allowedRoots {
			if clean == r || strings.HasPrefix(clean, r+"/") {
				allowed = true
				break
			}
		}
		if !allowed {
			return fault.New(fault.SafetyCheck, "path %q outside allowed roots", p)
		}
	}
	tw := tar.NewWriter(w)
	data := []byte("hello-host-paths")
	if err := tw.WriteHeader(&tar.Header{Name: strings.TrimPrefix(paths[0], "/"), Mode: 0o600, Size: int64(len(data))}); err != nil {
		return err
	}
	if _, err := tw.Write(data); err != nil {
		return err
	}
	return tw.Close()
}

func (f *fakeTarFiles) RestoreTar(_ context.Context, _ []string, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	f.restored = b
	return nil
}

func TestObserveBackupAndRestoreStreamHostPaths(t *testing.T) {
	t.Parallel()
	tf := &fakeTarFiles{}
	m := &Module{
		Files: tf,
		Roots: staticRoots{"/srv/data"},
	}

	// Out-of-root path must be rejected.
	errCall := &module.Call{
		Ctx:    context.Background(),
		Params: &api.StateBackupStreamParams{SourceKind: "host_paths", Paths: []string{"/etc/shadow"}},
		Emit:   func(any) error { return nil },
	}
	if _, err := m.backupStream(errCall); err == nil {
		t.Fatalf("expected out-of-root host_paths to be rejected")
	}

	// Allowed path streams frames with matching sha256.
	var streamed bytes.Buffer
	call := &module.Call{
		Ctx:    context.Background(),
		Params: &api.StateBackupStreamParams{SourceKind: "host_paths", Paths: []string{"/srv/data/app.conf"}},
		Emit: func(v any) error {
			f := v.(api.StateBackupStreamFrame)
			streamed.Write(f.Data)
			return nil
		},
	}
	resAny, err := m.backupStream(call)
	if err != nil {
		t.Fatalf("backupStream: %v", err)
	}
	res := resAny.(api.StateBackupStreamFrame)
	sum := sha256.Sum256(streamed.Bytes())
	if res.Bytes != int64(streamed.Len()) || res.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("stream summary mismatch: %+v vs len=%d", res, streamed.Len())
	}

	// Restore stream feeds session.input into RestoreTar.
	sent := false
	rCall := &module.Call{
		Ctx:    context.Background(),
		Params: &api.StateRestoreStreamParams{SourceKind: "host_paths"},
		Recv: func() (api.SessionInput, error) {
			if sent {
				return api.SessionInput{}, io.EOF
			}
			sent = true
			return api.SessionInput{Data: streamed.Bytes(), EOF: true}, nil
		},
	}
	rAny, err := m.restoreStream(rCall)
	if err != nil {
		t.Fatalf("restoreStream: %v", err)
	}
	rRes := rAny.(api.StateRestoreStreamResult)
	if rRes.Bytes != int64(streamed.Len()) || !bytes.Equal(tf.restored, streamed.Bytes()) {
		t.Fatalf("restoreStream bytes mismatch: %+v", rRes)
	}
}

type staticRoots []string

func (s staticRoots) Catalog(_ context.Context) (layout.Catalog, error) {
	roots := make([]layout.ServiceRoot, len(s))
	for i, p := range s {
		roots[i] = layout.ServiceRoot{Path: p}
	}
	return layout.NewCatalog(roots), nil
}
