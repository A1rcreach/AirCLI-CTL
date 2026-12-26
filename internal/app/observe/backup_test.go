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

	"errors"
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/teststore"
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

	// Restore stream feeds session.input into RestoreTar and records a committed journal op.
	st := teststore.Open(t, filepath.Join(t.TempDir(), "airctl.db"))
	j := journal.New(st, nil, "", clock.System{}, ids.Random{Clock: clock.System{}})
	j.Recoverer(string(api.OpStateRestoreStream), restoreStreamRecoverer)
	hwFactory := module.NewHostWriteFactory(j)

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
	hw := hwFactory(api.OpStateRestoreStream, 0, func(id string) { rCall.OpID = id })
	rAny, err := m.restoreStream(rCall, hw)
	if err != nil {
		t.Fatalf("restoreStream: %v", err)
	}
	rRes := rAny.(api.StateRestoreStreamResult)
	if rRes.Bytes != int64(streamed.Len()) || !bytes.Equal(tf.restored, streamed.Bytes()) {
		t.Fatalf("restoreStream bytes mismatch: %+v", rRes)
	}
	if rCall.OpID == "" {
		t.Fatal("expected restoreStream to record a journal OpID")
	}
	sc := journal.NewScope(j, func(port.Tx) struct{} { return struct{}{} })
	opRec, err := sc.Get(context.Background(), rCall.OpID)
	if err != nil {
		t.Fatalf("journal get: %v", err)
	}
	if journal.State(opRec.State) != journal.Committed {
		t.Fatalf("expected committed journal state, got %s", opRec.State)
	}

	// Interrupted restore stream must abort and record rolled_back in journal.
	streamErr := errors.New("client disconnected mid-stream")
	failCall := &module.Call{
		Ctx:    context.Background(),
		Params: &api.StateRestoreStreamParams{SourceKind: "host_paths"},
		Recv:   func() (api.SessionInput, error) { return api.SessionInput{}, streamErr },
	}
	failHW := hwFactory(api.OpStateRestoreStream, 0, func(id string) { failCall.OpID = id })
	if _, err := m.restoreStream(failCall, failHW); !errors.Is(err, streamErr) {
		t.Fatalf("expected %v, got %v", streamErr, err)
	}
	if failCall.OpID == "" {
		t.Fatal("expected failed restoreStream to have recorded a journal OpID")
	}
	failRec, err := sc.Get(context.Background(), failCall.OpID)
	if err != nil {
		t.Fatalf("journal get failed op: %v", err)
	}
	if journal.State(failRec.State) != journal.RolledBack {
		t.Fatalf("expected rolled_back journal state on interrupted restore, got %s", failRec.State)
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
