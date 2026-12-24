package backupkit

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/blobstore/filesystem"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

func TestSQLiteBackupRepoContract(t *testing.T) {
	RunBackupRepoContract(t, func(t *testing.T) (port.UnitOfWork[port.BackupRepo], func(nodeID string)) {
		s := NewSQLiteStore(t)
		return s, func(nodeID string) { s.MustSeedNode(t, nodeID) }
	})
}

func TestBlobStoreContract(t *testing.T) {
	t.Run("MemBlobStore", func(t *testing.T) {
		RunBlobStoreContract(t, func(t *testing.T) port.BlobStore {
			return NewMemBlobStore()
		})
	})
	t.Run("FilesystemBlobStore", func(t *testing.T) {
		RunBlobStoreContract(t, func(t *testing.T) port.BlobStore {
			bs, err := filesystem.Open(dbackup.FilesystemConfig{Path: t.TempDir()}, &hostfake.IDs{})
			if err != nil {
				t.Fatalf("filesystem.Open: %v", err)
			}
			return bs
		})
	})
}
