package backupkit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"iter"
	"sort"
	"strings"
	"sync"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// MemBlobStore is a concurrency-safe, contract-verified in-memory port.BlobStore
// and port.BlobStoreFactory for unit and module tests.
type MemBlobStore struct {
	mu         sync.Mutex
	Objects    map[string][]byte
	Metas      map[string]port.ObjectMeta
	Incomplete []port.IncompleteUpload
	Aborted    []port.IncompleteUpload
	PutErr     error
	GetErr     error
	DeleteErr  error
	ProbeErr   error
	OpenErr    error
	OnDelete   func(key string) error
}

var (
	_ port.BlobStore        = (*MemBlobStore)(nil)
	_ port.BlobStoreFactory = (*MemBlobStore)(nil)
)

// NewMemBlobStore returns an initialized MemBlobStore.
func NewMemBlobStore() *MemBlobStore {
	return &MemBlobStore{
		Objects: map[string][]byte{},
		Metas:   map[string]port.ObjectMeta{},
	}
}

// Open implements port.BlobStoreFactory by returning s itself.
func (s *MemBlobStore) Open(_ context.Context, _ dbackup.Target, _ []byte) (port.BlobStore, error) {
	if s.OpenErr != nil {
		return nil, s.OpenErr
	}
	return s, nil
}

// PutStream implements port.BlobStore.
func (s *MemBlobStore) PutStream(_ context.Context, key string, r io.Reader, opts port.PutOptions) (port.ObjectMeta, error) {
	if s.PutErr != nil {
		return port.ObjectMeta{}, s.PutErr
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return port.ObjectMeta{}, err
	}
	sum := sha256.Sum256(data)
	meta := port.ObjectMeta{
		Key:    key,
		Size:   int64(len(data)),
		SHA256: hex.EncodeToString(sum[:]),
		ETag:   hex.EncodeToString(sum[:16]),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if opts.CreateOnly {
		if _, exists := s.Objects[key]; exists {
			return port.ObjectMeta{}, fmt.Errorf("%w: key %q already exists", port.ErrBlobPrecondition, key)
		}
	}
	s.Objects[key] = data
	s.Metas[key] = meta
	return meta, nil
}

// GetStream implements port.BlobStore.
func (s *MemBlobStore) GetStream(_ context.Context, key string) (io.ReadCloser, port.ObjectMeta, error) {
	if s.GetErr != nil {
		return nil, port.ObjectMeta{}, s.GetErr
	}
	s.mu.Lock()
	data, ok := s.Objects[key]
	meta := s.Metas[key]
	s.mu.Unlock()
	if !ok {
		return nil, port.ObjectMeta{}, fmt.Errorf("%w: key %q not found", port.ErrBlobPermanent, key)
	}
	cp := append([]byte(nil), data...)
	return io.NopCloser(bytes.NewReader(cp)), meta, nil
}

// Head implements port.BlobStore.
func (s *MemBlobStore) Head(_ context.Context, key string) (port.ObjectMeta, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	meta, ok := s.Metas[key]
	return meta, ok, nil
}

// List implements port.BlobStore.
func (s *MemBlobStore) List(_ context.Context, prefix string) iter.Seq2[port.ObjectMeta, error] {
	s.mu.Lock()
	var keys []string
	for k := range s.Metas {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := make([]port.ObjectMeta, 0, len(keys))
	for _, k := range keys {
		out = append(out, s.Metas[k])
	}
	s.mu.Unlock()
	return func(yield func(port.ObjectMeta, error) bool) {
		for _, m := range out {
			if !yield(m, nil) {
				return
			}
		}
	}
}

// Delete implements port.BlobStore.
func (s *MemBlobStore) Delete(_ context.Context, key string) error {
	if s.OnDelete != nil {
		if err := s.OnDelete(key); err != nil {
			return err
		}
	}
	if s.DeleteErr != nil {
		return s.DeleteErr
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.Objects, key)
	delete(s.Metas, key)
	return nil
}

// ListIncompleteUploads implements port.BlobStore.
func (s *MemBlobStore) ListIncompleteUploads(_ context.Context, prefix string) ([]port.IncompleteUpload, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []port.IncompleteUpload
	for _, u := range s.Incomplete {
		if strings.HasPrefix(u.Key, prefix) {
			out = append(out, u)
		}
	}
	return out, nil
}

// AbortUpload implements port.BlobStore.
func (s *MemBlobStore) AbortUpload(_ context.Context, u port.IncompleteUpload) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Aborted = append(s.Aborted, u)
	return nil
}

// Capabilities implements port.BlobStore.
func (s *MemBlobStore) Capabilities() port.BlobCapabilities {
	return port.BlobCapabilities{AtomicCreateOnly: true}
}

// Probe implements port.BlobStore.
func (s *MemBlobStore) Probe(_ context.Context) (port.ProbeReport, error) {
	if s.ProbeErr != nil {
		return port.ProbeReport{}, s.ProbeErr
	}
	return port.ProbeReport{Reachable: true, ConditionalCreateSupported: true}, nil
}

// Has reports whether key currently exists in the store.
func (s *MemBlobStore) Has(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.Objects[key]
	return ok
}

// Raw returns a copy of the stored bytes for key.
func (s *MemBlobStore) Raw(key string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.Objects[key]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), b...), true
}
