package node_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	nodemod "github.com/A1rcreach/AirCLI-CTL/internal/control/app/node"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

type memBackupLink struct {
	files  map[string][]byte
	reads  int
	stages int
}

func (m *memBackupLink) key(service, archive string) string { return service + "/" + archive }

func (m *memBackupLink) BackupReadRange(_ context.Context, service, archive string, offset, limit int64) ([]byte, int64, error) {
	m.reads++
	b, ok := m.files[m.key(service, archive)]
	if !ok {
		return nil, 0, errArchiveMissing
	}
	size := int64(len(b))
	if offset >= size {
		return []byte{}, size, nil
	}
	end := offset + limit
	if end > size {
		end = size
	}
	return append([]byte(nil), b[offset:end]...), size, nil
}

func (m *memBackupLink) BackupStageChunk(_ context.Context, service, archive string, index, total int, data []byte, contentSHA256 string, remapsJSON []byte) error {
	m.stages++
	if m.files == nil {
		m.files = map[string][]byte{}
	}
	k := m.key(service, archive)
	partial := k + ".partial"
	if index == 0 {
		m.files[partial] = append([]byte(nil), data...)
		if len(remapsJSON) > 0 {
			m.files[k+".remaps.json"] = append([]byte(nil), remapsJSON...)
		}
	} else {
		m.files[partial] = append(m.files[partial], data...)
	}
	if index == total-1 {
		if sha256hex.Sum(m.files[partial]) != contentSHA256 {
			delete(m.files, partial)
			return errArchiveMissing
		}
		m.files[k] = m.files[partial]
		delete(m.files, partial)
	}
	return nil
}

var errArchiveMissing = errString("missing")

type errString string

func (m *memBackupLink) BackupRemove(_ context.Context, service, archive string) error {
	k := m.key(service, archive)
	delete(m.files, k)
	delete(m.files, k+".remaps.json")
	delete(m.files, k+".partial")
	return nil
}

func (e errString) Error() string { return string(e) }

func TestHostArchivesRoundTrip(t *testing.T) {
	link := &memBackupLink{files: map[string][]byte{"svc/a.tar.gz": []byte("from-disk")}}
	store := &nodemod.HostArchives{Link: link}
	rc, err := store.OpenArchive(context.Background(), "svc", "a.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || string(raw) != "from-disk" || link.reads != 1 {
		t.Fatalf("read %q %v reads=%d", raw, err, link.reads)
	}
	data := []byte("staged")
	if err := store.StageRestoreStream(context.Background(), "svc", "b.tar.gz", int64(len(data)), bytes.NewReader(data), []dn.RestoreRemap{{RunAsUser: "app", RunAsGroup: "app"}}, sha256hex.Sum(data), "job-1"); err != nil {
		t.Fatal(err)
	}
	if string(link.files["svc/b.tar.gz"]) != "staged" {
		t.Fatalf("%+v", link.files)
	}
	if link.files["svc/b.tar.gz.remaps.json"] == nil {
		t.Fatal("expected remaps sidecar")
	}
	var side dn.RemapsSidecar
	if err := json.Unmarshal(link.files["svc/b.tar.gz.remaps.json"], &side); err != nil || side.JobID != "job-1" || len(side.Remaps) != 1 {
		t.Fatalf("sidecar %+v err=%v", side, err)
	}
}

func TestHostArchivesLargeChunked(t *testing.T) {
	link := &memBackupLink{files: map[string][]byte{}}
	store := &nodemod.HostArchives{Link: link}
	// Just over 3 MiB so it cannot fit in the old single-shot limit.
	raw := make([]byte, 3<<20+100)
	for i := range raw {
		raw[i] = byte(i)
	}
	if err := store.StageRestoreStream(context.Background(), "svc", "big.tar.gz", int64(len(raw)), bytes.NewReader(raw), []dn.RestoreRemap{{RunAsUser: "app", RunAsGroup: "app"}}, sha256hex.Sum(raw), "job-1"); err != nil {
		t.Fatal(err)
	}
	rc, err := store.OpenArchive(context.Background(), "svc", "big.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(raw) || sha256hex.Sum(got) != sha256hex.Sum(raw) {
		t.Fatalf("len %d want %d", len(got), len(raw))
	}
	wantChunks := (len(raw) + api.ArchiveChunkBytes - 1) / api.ArchiveChunkBytes
	if link.stages != wantChunks {
		t.Fatalf("stages %d want %d", link.stages, wantChunks)
	}
}

func TestProductionArchivesWiringShape(t *testing.T) {
	link := &memBackupLink{files: map[string][]byte{}}
	mod := &nodemod.Module{Archives: &nodemod.HostArchives{Link: link}}
	if mod.Archives == nil {
		t.Fatal("Archives must be set for production restore")
	}
	if err := mod.Archives.StageRestoreStream(context.Background(), "svc", "x.tar.gz", 1, bytes.NewReader([]byte("x")), []dn.RestoreRemap{{RunAsUser: "u", RunAsGroup: "g"}}, sha256hex.Sum([]byte("x")), "job-3"); err != nil {
		t.Fatal(err)
	}
	rc, err := mod.Archives.OpenArchive(context.Background(), "svc", "x.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || string(raw) != "x" {
		t.Fatalf("%q %v", raw, err)
	}
}
