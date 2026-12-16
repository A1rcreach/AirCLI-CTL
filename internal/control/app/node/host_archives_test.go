package node_test

import (
	"context"
	"testing"

	nodemod "github.com/A1rcreach/AirCLI-CTL/internal/control/app/node"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
)

type memBackupLink struct {
	files map[string][]byte
	reads int
	stages int
}

func (m *memBackupLink) key(service, archive string) string { return service + "/" + archive }

func (m *memBackupLink) BackupRead(_ context.Context, service, archive string) ([]byte, error) {
	m.reads++
	b, ok := m.files[m.key(service, archive)]
	if !ok {
		return nil, errArchiveMissing
	}
	return append([]byte(nil), b...), nil
}

func (m *memBackupLink) BackupStage(_ context.Context, service, archive string, data []byte) error {
	m.stages++
	if m.files == nil {
		m.files = map[string][]byte{}
	}
	m.files[m.key(service, archive)] = append([]byte(nil), data...)
	return nil
}

var errArchiveMissing = errString("missing")

type errString string

func (e errString) Error() string { return string(e) }

func TestHostArchivesRoundTrip(t *testing.T) {
	link := &memBackupLink{files: map[string][]byte{"svc/a.tar.gz": []byte("from-disk")}}
	store := &nodemod.HostArchives{Link: link}
	raw, err := store.ReadArchive(context.Background(), "svc", "a.tar.gz")
	if err != nil || string(raw) != "from-disk" || link.reads != 1 {
		t.Fatalf("read %q %v reads=%d", raw, err, link.reads)
	}
	if err := store.StageRestore(context.Background(), "svc", "b.tar.gz", []byte("staged"), []dn.RestoreRemap{{RunAsUser: "app", RunAsGroup: "app"}}); err != nil {
		t.Fatal(err)
	}
	if link.stages != 1 || string(link.files["svc/b.tar.gz"]) != "staged" {
		t.Fatalf("%+v", link.files)
	}
}

func TestProductionArchivesWiringShape(t *testing.T) {
	// Mirrors cmd/airctl/nodehub: when a BackupLink is present, Archives is non-nil
	// and implements ArchiveStore through the host channel.
	link := &memBackupLink{files: map[string][]byte{}}
	mod := &nodemod.Module{Archives: &nodemod.HostArchives{Link: link}}
	if mod.Archives == nil {
		t.Fatal("Archives must be set for production restore")
	}
	if err := mod.Archives.StageRestore(context.Background(), "svc", "x.tar.gz", []byte("x"), nil); err != nil {
		t.Fatal(err)
	}
	raw, err := mod.Archives.ReadArchive(context.Background(), "svc", "x.tar.gz")
	if err != nil || string(raw) != "x" {
		t.Fatalf("%q %v", raw, err)
	}
}
