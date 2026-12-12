package port

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/unit"
)

// BackendCaps lists what a backend can do; Observe is always true.
type BackendCaps struct {
	Install, Remove, Start, Stop, Restart, Reload, Enable, Logs bool
	Observe                                                     bool
}

// Artifact is what a backend puts on the system for a spec.
type Artifact struct {
	Name   string // unit name
	Body   []byte // unit text
	Digest string // sha256 of Body
}

// Original is an external artifact as found (adopt saves it; restore
// puts it back).
type Original struct {
	Name string
	Body []byte
	Path string
	// Vendor: the original lives outside the admin unit directory, so
	// removing airctl's artifact restores it.
	Vendor bool
}

// Observation is backend-neutral live state.
type Observation struct {
	Present        bool
	LoadState      string
	ActiveState    string
	SubState       string
	UnitFileState  string
	FragmentPath   string
	ArtifactDigest string // sha256 of the artifact on disk ("" = none)
	DropIns        []string
	ExecStart      []string
	User, Group    string
	WorkingDir     string
	MainPID        uint32
	NRestarts      uint32
	ExecMainStatus int32
}

// Active reports whether the service is running or starting.
func (o Observation) Active() bool {
	return o.ActiveState == "active" || o.ActiveState == "activating" || o.ActiveState == "reloading"
}

// Backend translates a service contract and drives one runtime. Owned by
// app/service; implemented in adapter/backend/*. Missing capabilities
// return ErrUnsupported.
type Backend interface {
	Kind() service.BackendKind
	Caps() BackendCaps
	// Render is a pure translation; call it before Begin to plan.
	Render(s service.Spec, o unit.Options) (Artifact, error)
	// Verify checks an artifact without installing it.
	Verify(ctx context.Context, a Artifact) error
	// Install writes the artifact atomically and makes the runtime load it.
	Install(ctx context.Context, a Artifact) error
	// Remove deletes airctl's artifact and makes the runtime forget it.
	Remove(ctx context.Context, name string) error
	Start(ctx context.Context, name string) (JobResult, error)
	Stop(ctx context.Context, name string) (JobResult, error)
	Restart(ctx context.Context, name string) (JobResult, error)
	// Reload asks a running service to re-read its configuration without
	// a restart (Caps().Reload; otherwise AIR-UNSUPPORTED).
	Reload(ctx context.Context, name string) (JobResult, error)
	SetEnabled(ctx context.Context, name string, on bool) error
	Observe(ctx context.Context, s service.Spec) (Observation, error)
	// ReadArtifact reads the artifact the runtime currently uses for name.
	ReadArtifact(ctx context.Context, name string) (Original, error)
	// Restore puts an original back: a vendor original by removing
	// airctl's artifact, any other by reinstalling its body.
	Restore(ctx context.Context, o Original) error
	Logs(ctx context.Context, name string, lines int) ([]string, error)
}

// Backends selects the backend of a service.
type Backends interface {
	For(k service.BackendKind) (Backend, error)
}
