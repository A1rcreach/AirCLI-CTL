package node

import (
	"bytes"
	"context"
	"encoding/json"
	"io"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Portable extracts and applies portable control-plane objects in one local
// transaction on the calling node. Implementations must not leave a partial
// apply on error.
type Portable interface {
	Extract(ctx context.Context, refs []dn.SyncObjectRef) (dn.PortablePayload, error)
	Apply(ctx context.Context, payload dn.PortablePayload, conflict dn.ConflictPolicy) error
}

// PlanApplier runs desired IntentsJSON through the existing Plan path.
type PlanApplier interface {
	ApplySteps(ctx context.Context, key string, steps []api.Step) error
}

// ArchiveStore reads a local service archive as a stream and stages a restored
// archive incrementally without starting the service (admin confirm is separate).
type ArchiveStore interface {
	OpenArchive(ctx context.Context, service, archive string) (io.ReadCloser, error)
	StageRestoreStream(ctx context.Context, service, archive string, size int64, r io.Reader, remaps []dn.RestoreRemap, contentSHA256, jobID string) error
	AbortStagedRestore(ctx context.Context, service, archive string) error
}

// MemPortable is an in-memory Portable for tests.
type MemPortable struct {
	Objects   map[string]json.RawMessage // key kind/name
	FailApply bool
}

func (m *MemPortable) key(kind, name string) string { return kind + "/" + name }

func (m *MemPortable) Extract(_ context.Context, refs []dn.SyncObjectRef) (dn.PortablePayload, error) {
	if m.Objects == nil {
		m.Objects = map[string]json.RawMessage{}
	}
	var out dn.PortablePayload
	for _, r := range refs {
		body, ok := m.Objects[m.key(r.Kind, r.Name)]
		if !ok {
			return out, fault.User(fault.NotFound, "err.detail.node.portable_object_missing", map[string]string{"kind": r.Kind, "name": r.Name}, "portable object %s/%s not found", r.Kind, r.Name)
		}
		out.Objects = append(out.Objects, dn.PortableObject{Kind: r.Kind, Name: r.Name, Body: body})
	}
	return out, nil
}

func (m *MemPortable) Apply(_ context.Context, payload dn.PortablePayload, conflict dn.ConflictPolicy) error {
	if m.FailApply {
		return fault.User(fault.Invalid, "err.detail.node.portable_apply_refused", nil, "portable apply refused")
	}
	if m.Objects == nil {
		m.Objects = map[string]json.RawMessage{}
	}
	// Stage then commit: copy into a temp map first so failure leaves nothing.
	next := make(map[string]json.RawMessage, len(m.Objects)+len(payload.Objects))
	for k, v := range m.Objects {
		next[k] = v
	}
	for _, o := range payload.Objects {
		k := m.key(o.Kind, o.Name)
		if _, exists := next[k]; exists && conflict == dn.ConflictReject {
			return fault.User(fault.Conflict, "err.detail.node.portable_conflict", map[string]string{"name": k}, "conflict on %s", k)
		}
		next[k] = o.Body
	}
	m.Objects = next
	return nil
}

// MemPlan records applied steps.
type MemPlan struct {
	Keys  []string
	Steps [][]api.Step
	Fail  bool
}

func (m *MemPlan) ApplySteps(_ context.Context, key string, steps []api.Step) error {
	if m.Fail {
		return fault.User(fault.Invalid, "err.detail.node.plan_apply_refused", nil, "plan apply refused")
	}
	m.Keys = append(m.Keys, key)
	cp := append([]api.Step(nil), steps...)
	m.Steps = append(m.Steps, cp)
	return nil
}

// MemArchive is an in-memory ArchiveStore for tests.
type MemArchive struct {
	ByName    map[string][]byte // service/archive
	Staged    []StagedRestore
	FailStage bool
}

// StagedRestore is one staged restore without start.
type StagedRestore struct {
	Service string
	Archive string
	Data    []byte
	Remaps  []dn.RestoreRemap
	JobID   string
}

func (m *MemArchive) key(service, archive string) string { return service + "/" + archive }

func (m *MemArchive) OpenArchive(_ context.Context, service, archive string) (io.ReadCloser, error) {
	if m.ByName == nil {
		return nil, fault.User(fault.NotFound, "err.detail.node.archive_missing", map[string]string{"service": service, "archive": archive}, "archive %s/%s not found", service, archive)
	}
	b, ok := m.ByName[m.key(service, archive)]
	if !ok {
		return nil, fault.User(fault.NotFound, "err.detail.node.archive_missing", map[string]string{"service": service, "archive": archive}, "archive %s/%s not found", service, archive)
	}
	return io.NopCloser(bytes.NewReader(append([]byte(nil), b...))), nil
}

func (m *MemArchive) StageRestoreStream(_ context.Context, service, archive string, _ int64, r io.Reader, remaps []dn.RestoreRemap, _ string, jobID string) error {
	if m.FailStage {
		return fault.User(fault.Invalid, "err.detail.node.stage_restore_refused", nil, "stage restore refused")
	}
	data, err := io.ReadAll(io.LimitReader(r, (512<<20)+1))
	if err != nil {
		return err
	}
	m.Staged = append(m.Staged, StagedRestore{
		Service: service, Archive: archive, Data: data,
		Remaps: append([]dn.RestoreRemap(nil), remaps...), JobID: jobID,
	})
	return nil
}

func (m *MemArchive) AbortStagedRestore(_ context.Context, service, archive string) error {
	key := m.key(service, archive)
	if m.ByName != nil {
		delete(m.ByName, key)
		delete(m.ByName, key+".partial")
		delete(m.ByName, key+".remaps.json")
	}
	kept := m.Staged[:0]
	for _, s := range m.Staged {
		if s.Service == service && s.Archive == archive {
			continue
		}
		kept = append(kept, s)
	}
	m.Staged = kept
	return nil
}
