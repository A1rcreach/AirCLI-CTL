package spi

import (
	"context"
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/registry"
)

// RuntimeKind names a runtime services live in.
type RuntimeKind string

// Runtimes.
const (
	RuntimeSystemd RuntimeKind = "systemd"
	RuntimeDocker  RuntimeKind = "docker"
	RuntimeKube    RuntimeKind = "kube"
)

// RuntimeKinds lists the runtimes (a test holds them to the runtime
// table, internal/runtimes: the SPI keeps its own type).
var RuntimeKinds = []RuntimeKind{RuntimeSystemd, RuntimeDocker, RuntimeKube}

// Ref points at one service object in one runtime: a tagged variant,
// exactly one branch set (the one Kind names).
type Ref struct {
	Kind    RuntimeKind
	Systemd *SystemdRef
	Docker  *DockerRef
	Kube    *KubeRef
}

// SystemdRef is a systemd unit.
type SystemdRef struct{ Unit string }

// Runtime states (RuntimeStatus.State).
const (
	RuntimeNotInstalled = "not_installed"
	RuntimeStopped      = "stopped"
	RuntimeUnreachable  = "unreachable"
	RuntimeReady        = "ready"
)

// Text is a catalog key and the values of its placeholders. Empty Key
// means no text. Host adapters store keys; observe turns them into
// api.Text for the wire.
type Text struct {
	Key  string
	Args map[string]string
}

// Key builds a Text from a catalog key and name, value pairs.
func Key(key string, kv ...string) Text {
	t := Text{Key: key}
	if len(kv) > 0 {
		t.Args = make(map[string]string, len(kv)/2)
		for i := 0; i+1 < len(kv); i += 2 {
			t.Args[kv[i]] = kv[i+1]
		}
	}
	return t
}

// RuntimeStatus is whether a runtime can be used now.
type RuntimeStatus struct {
	Kind     RuntimeKind
	State    string // RuntimeNotInstalled … RuntimeReady
	Version  string
	Endpoint string // socket or API address, never a credential
	Reason   Text
	// Flavor is the engine behind a runtime's API when more than one
	// speaks it (docker: docker or podman; "" for the others).
	Flavor string
	// Unsupported are the runtime-scope extensions this engine cannot do,
	// each with why (its flavor lacks them).
	Unsupported map[string]Text
}

// PathReporter is an Observer that names the host paths an object it
// observed uses (a container's bind and volume mounts, a workload's
// hostPath volumes). The monitor attributes them to the object's owner;
// an observer without one (systemd: its paths come from the unit and
// the processes) reports none.
type PathReporter interface {
	ObservedPaths(o Observation) []HostPath
}

// VitalsReporter is an Observer that reads an observed object's vital
// signs in one shape for every runtime: its state words, how often it
// restarted, its main process and how many of its parts run of how many
// it asks for. The monitor's health check and the control plane's time
// series read them; the per-runtime reading lives in the backend.
type VitalsReporter interface {
	Vitals(o Observation) Vitals
}

// Vitals are an object's vital signs: State in the runtime's own words
// ("active/running", "running/healthy", "2/3 running"), Restarts the
// restarts it counted (a unit's NRestarts, a container's RestartCount,
// the sum over compose members or pods), PID its main process (0 =
// none or not a host process), Running and Desired its parts (a unit or
// container: 0 or 1 of 1; a project: members; a workload: ready of
// replicas). The zero value is an object that is gone.
type Vitals struct {
	State            string
	Restarts, PID    uint32
	Running, Desired int
}

// PortReporter is an Observer that attributes actual host TCP listening ports
// to an observed object using the object's observation and host socket
// listeners. Per-runtime attribution lives exclusively in the backend.
type PortReporter interface {
	ObservedPorts(ref Ref, o Observation, listeners []Listener) []int
}

// HostPath is a host path an object uses: Kind is how (bind|volume|
// hostPath), Detail which part of the object uses it ("container web").
type HostPath struct {
	Path, Kind, Detail string
	RW                 bool
}

// Native is the runtime's own report of an object: a tagged variant.
type Native struct {
	Systemd *SystemdNative
	Docker  *DockerNative
	Compose *ComposeNative
	Kube    *KubeNative
}

// SystemdNative is a unit as systemd reports it.
type SystemdNative struct {
	LoadState, LoadError, ActiveState, SubState, UnitFileState string
	FragmentPath                                               string
	DropIns                                                    []string // drop-ins other than airctl's own
	ExecStart                                                  []string
	User, Group, WorkingDir                                    string
	MainPID, NRestarts                                         uint32
	ExecMainStatus                                             int32
	CanReload                                                  bool
	SocketUnits                                                []string
	SocketPorts                                                []int
}

// Observation is one look at an object; Present=false: the runtime has
// no such object.
type Observation struct {
	Present bool
	Native  Native
	// RunUser is the account the object runs as (systemd's User=, a
	// container's Config.User; "" = not reported).
	RunUser string
	// Artifact is airctl's artifact on the object (a systemd drop-in;
	// nil = none).
	Artifact []byte
	// Replaced, for an absent object, is the identity of another object
	// now under the reference's name (a container recreated under the
	// same name: its ID); "" = none.
	Replaced string
}

// Candidate is an object of a runtime that no service may yet name.
// Summary, Blocked and Observed are result.* catalog keys; their Args
// fill the placeholders. Blocked, when set, says why it cannot be
// adopted; Observed why it can only be registered (a tool other than
// airctl keeps it converged).
type Candidate struct {
	Source       string // unit|container|compose|workload
	Ref          Ref
	Summary      string
	SummaryArgs  map[string]string
	Blocked      string
	BlockedArgs  map[string]string
	Observed     string
	ObservedArgs map[string]string
	// Docker is a container's or compose project's metadata (never its
	// environment or anything secret); nil for another source.
	Docker *DockerCandidate
	// Anchors are the host directories the object is anchored to (clean
	// absolute paths): a container's bind sources, a compose project's
	// working directory and its members' bind sources, a workload's
	// hostPath volumes; none for a unit (its paths come from the unit
	// and its processes).
	Anchors []string
}

// DockerCandidate is what discovery needs to know of a container or a
// compose project: its compose project and where it was brought up
// from, its image, state and restart policy, whether it is a one-off or
// removes itself, when it was created, the labels discovery reads
// (CandidateLabels only), a project's members and a container's bind
// sources.
type DockerCandidate struct {
	Project     string
	WorkingDir  string
	ConfigFiles []string
	Image       string
	Status      string // created|running|paused|restarting|removing|exited|dead; a project's: running when any member runs
	ExitCode    int
	Restart     string // no|always|unless-stopped|on-failure[:N]
	AutoRemove  bool
	Oneoff      bool
	Created     int64 // unix seconds (a project's: its oldest member's)
	Labels      map[string]string
	Members     []DockerMember // a project's containers
	Binds       []string       // a container's bind sources (absolute); a project's: its members'
}

// DockerMember is one container of a compose project as discovery sees it.
type DockerMember struct {
	Name, ID, Component string
	Status              string
	ExitCode            int
	Restart             string
}

// CandidateLabels are the label keys (and prefixes, ending in '.') a
// candidate carries: compose's, AirCreach's own and those naming an
// orchestrator or tool that keeps the container (never another label:
// a label may carry anything).
var CandidateLabels = []string{"com.docker.compose.project", "com.docker.compose.service", "com.docker.compose.oneoff",
	"com.docker.compose.project.working_dir", "com.docker.compose.project.config_files", "com.docker.compose.version",
	"aircreach.", "airctl.", "com.docker.swarm.", "com.docker.stack.namespace", "io.kubernetes.", "annotation.io.kubernetes.",
	"com.docker.buildx.", "org.testcontainers", "devcontainer.", "dev.containers.", "org.opencontainers.image.title",
	"org.opencontainers.image.source", "org.opencontainers.image.version"}

// PickLabels keeps the CandidateLabels of labels.
func PickLabels(labels map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range labels {
		for _, w := range CandidateLabels {
			if k == w || strings.HasSuffix(w, ".") && strings.HasPrefix(k, w) {
				out[k] = v
				break
			}
		}
	}
	return out
}

// Candidate sources.
const (
	SourceUnit      = "unit"
	SourceContainer = "container"
	SourceCompose   = "compose"
	SourceWorkload  = "workload"
)

// LogQuery asks for log lines: those after Cursor (a follow), else those
// since Since (unix seconds), else the last Tail lines; MaxLines and
// MaxBytes bound one answer (the lines, the text).
type LogQuery struct {
	Tail     int
	Since    int64
	Cursor   string
	MaxLines int
	MaxBytes int
}

// LogLine is one log line: when it was written (unix seconds) and its
// text.
type LogLine struct {
	At   int64
	Text string
}

// LogChunk is an answer to a LogQuery: the lines, the cursor of the last
// one (to follow from) and whether a size limit cut the answer.
type LogChunk struct {
	Lines  []LogLine
	Cursor string
	Cut    bool
}

// Action is a lifecycle action.
type Action string

// Actions.
const (
	ActStart   Action = "start"
	ActStop    Action = "stop"
	ActRestart Action = "restart"
	ActReload  Action = "reload"
	ActEnable  Action = "enable"
	ActDisable Action = "disable"
)

// Actions lists every action.
var Actions = []Action{ActStart, ActStop, ActRestart, ActReload, ActEnable, ActDisable}

// Inverse is the action that takes a back: start and stop, enable and
// disable undo each other; restart and reload cannot be undone ("").
func Inverse(a Action) Action {
	return map[Action]Action{ActStart: ActStop, ActStop: ActStart, ActEnable: ActDisable, ActDisable: ActEnable}[a]
}

// Support is whether one operation is possible on an object now, and
// why not (Reason is set when OK is false).
type Support struct {
	OK     bool
	Reason Text
}

// The generic reads Capabilities.Read names.
const (
	ReadLogs       = "logs"
	ReadLogsFollow = "logs.follow"
	ReadStats      = "stats"
)

// Capabilities is what can be done with an object now: each lifecycle
// action, each generic read and each object-scope extension of its
// runtime (by name; the operation contract declares the names).
type Capabilities struct {
	Ops  map[Action]Support
	Read map[string]Support
	Ext  map[string]Support
}

// Sample is a resource sample of an object: cumulative CPU time,
// memory in use and its limit (0 = none), tasks, bytes read and written,
// network bytes received and sent, and when it was taken (unix seconds).
// A counter the runtime does not keep is -1. CPURate is the CPU in use
// now in nanocores, for a runtime that reports a rate instead of a
// counter (Kubernetes' metrics API; -1 = not reported).
type Sample struct {
	CPUNanos, MemBytes, MemLimit, Pids, IORead, IOWrite, NetRx, NetTx int64
	CPURate                                                           int64
	At                                                                int64
}

// Observer is the read of one runtime's objects (what the read-only
// modules may hold).
type Observer interface {
	Kind() RuntimeKind
	Observe(ctx context.Context, r Ref) (Observation, error)
}

// Discoverer is the read of what one runtime holds (what the read-only
// modules may hold).
type Discoverer interface {
	Kind() RuntimeKind
	Probe(ctx context.Context) RuntimeStatus
	// Discover lists the runtime's objects (registered or not).
	Discover(ctx context.Context) ([]Candidate, error)
}

// Discoverers lists the discoverers of every runtime, by kind.
type Discoverers interface {
	Discoverers() []Discoverer
}

// Backend is one runtime (strategy by kind): it reads objects and, for
// the plan executors only, acts on them.
type Backend interface {
	Observer
	Discoverer
	// Describe is what the object supports now, given its observation.
	Describe(ctx context.Context, r Ref, o Observation) Capabilities
	Logs(ctx context.Context, r Ref, q LogQuery) (LogChunk, error)
	// Act performs a (only the plan executors call it; Inverse(a) is
	// recorded as its undo before).
	Act(ctx context.Context, r Ref, a Action) error
}

// Stats is the optional resource sampling of a backend; Describe reports
// Stats supported only for a backend that implements it.
type Stats interface {
	Stats(ctx context.Context, r Ref) (Sample, error)
}

// Watcher is the optional change feed of a backend: the objects whose
// state changed, only as a cue to observe them again (never a state).
// The channel closes when the feed ends; the caller subscribes again.
type Watcher interface {
	Watch(ctx context.Context) (<-chan Ref, error)
}

// Extension is the optional extension operations of a backend: the
// operations only its runtime has. The operation contract declares them
// (name, read or write, reversible or final, params and result as JSON);
// the backend implements them by name and answers fault.Unsupported for
// a name it does not know. r names the object of an object-scope
// extension and is nil for a runtime-scope one.
type Extension interface {
	// ExtRead answers a read.
	ExtRead(ctx context.Context, r *Ref, name string, params []byte) ([]byte, error)
	// ExtUndoOf is the undo of acting (nil = nothing to undo), computed
	// before the act so the plan records it first.
	ExtUndoOf(ctx context.Context, r *Ref, name string, params []byte) ([]byte, error)
	// ExtAct performs a write. Replaced, when the act replaced the object
	// r names (created, recreated: the new one; removed: the same name
	// with no identity), is what r names now; nil otherwise.
	ExtAct(ctx context.Context, r *Ref, name string, params []byte) (replaced *Ref, err error)
	// ExtUndo takes an act back with the undo ExtUndoOf gave.
	ExtUndo(ctx context.Context, r *Ref, name string, undo []byte) error
	// ExtDone tells whether a final write already took effect (crash
	// recovery: then the plan commits instead of rolling back).
	ExtDone(ctx context.Context, r *Ref, name string, params []byte) (bool, error)
	// ExtLong runs a long task, reporting progress lines; secret is the
	// opened credential the call named (nil = none), used for the task
	// alone.
	ExtLong(ctx context.Context, name string, params, secret []byte, progress func(line string)) error
}

// Starter is the optional start of a runtime itself (its engine), for a
// runtime that can be installed but stopped; Stop undoes it.
type Starter interface {
	Start(ctx context.Context) error
	Stop(ctx context.Context) error
}

// Observers selects the observer of a runtime.
type Observers interface {
	Observer(k RuntimeKind) (Observer, error)
}

// Backends selects the backend of a runtime.
type Backends interface {
	Observers
	Discoverers
	For(k RuntimeKind) (Backend, error)
	// All lists the backends, by kind.
	All() []Backend
}

// BackendSet is an immutable set of runtime backends indexed by RuntimeKind.
type BackendSet struct {
	reg *registry.Registry[RuntimeKind, Backend]
}

var _ Backends = (*BackendSet)(nil)

// NewBackendSet indexes bs by their kind, rejecting duplicate runtime kinds.
func NewBackendSet(bs ...Backend) (*BackendSet, error) {
	entries := make([]registry.Entry[RuntimeKind, Backend], 0, len(bs))
	for _, b := range bs {
		if b == nil {
			return nil, fmt.Errorf("spi: nil backend")
		}
		entries = append(entries, registry.Entry[RuntimeKind, Backend]{Key: b.Kind(), Value: b})
	}
	reg, err := registry.New(entries...)
	if err != nil {
		return nil, fmt.Errorf("spi: %w", err)
	}
	return &BackendSet{reg: reg}, nil
}

// MustBackendSet builds a BackendSet and panics on duplicate kinds or nil entries.
func MustBackendSet(bs ...Backend) *BackendSet {
	s, err := NewBackendSet(bs...)
	if err != nil {
		panic(err)
	}
	return s
}

// For returns the backend of kind k; an unknown kind is unsupported.
func (s *BackendSet) For(k RuntimeKind) (Backend, error) {
	if s != nil {
		if b, ok := s.reg.Get(k); ok {
			return b, nil
		}
	}
	return nil, fault.User(fault.Unsupported, "err.detail.runtime.runtime_available_host", map[string]string{"runtime": fmt.Sprint(k)}, "runtime %q is not available on this host", k)
}

// Observer returns the backend of kind k as an observer.
func (s *BackendSet) Observer(k RuntimeKind) (Observer, error) { return s.For(k) }

// Discoverers lists the backends as discoverers, sorted by kind.
func (s *BackendSet) Discoverers() []Discoverer {
	out := []Discoverer{}
	for _, b := range s.All() {
		out = append(out, b)
	}
	return out
}

var _ Discoverers = (*BackendSet)(nil)

// All lists the backends sorted by kind.
func (s *BackendSet) All() []Backend {
	if s == nil || s.reg == nil {
		return []Backend{}
	}
	return registry.SortedValues(s.reg)
}
