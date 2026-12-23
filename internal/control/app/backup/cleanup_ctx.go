package backup

import (
	"context"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/redact"
)

// Bounded timeouts for post-cancellation DB commits, audit/alert writes, and
// remote BlobStore cleanup rollbacks. Package-level vars allow deterministic
// shortening in tests.
var (
	dbCommitTimeout    = 10 * time.Second
	blobCleanupTimeout = 30 * time.Second
)

// cleanupContext returns a detached context bounded by timeout so cleanup and
// compensation paths can finish after parent cancellation without hanging
// module Stop() indefinitely.
func cleanupContext(timeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), timeout)
}

// runPatch constructs a port.RunPatch with mandatory redaction of ErrorDetail
// so no caller can persist raw secrets, URLs, or multiline error payloads.
func runPatch(startedAt, finishedAt *int64, bytesWritten int64, errCode, errDetail string) port.RunPatch {
	return port.RunPatch{
		StartedAt:    startedAt,
		FinishedAt:   finishedAt,
		BytesWritten: bytesWritten,
		ErrorCode:    errCode,
		ErrorDetail:  redact.Line(errDetail),
	}
}

func (m *Module) writeCleanup(fn func(port.BackupRepo) error) error {
	ctx, cancel := cleanupContext(dbCommitTimeout)
	defer cancel()
	return m.Store.Write(ctx, fn)
}

func (m *Module) readCleanup(fn func(port.BackupRepo) error) error {
	ctx, cancel := cleanupContext(dbCommitTimeout)
	defer cancel()
	return m.Store.Read(ctx, fn)
}

func (m *Module) deleteBlobBounded(store port.BlobStore, key string) error {
	ctx, cancel := cleanupContext(blobCleanupTimeout)
	defer cancel()
	return store.Delete(ctx, key)
}
