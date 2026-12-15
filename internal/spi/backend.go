package spi

import (
	"context"
	"maps"
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// RuntimeKind names a runtime services live in.
type RuntimeKind string

// Runtimes.
const (
	RuntimeSystemd RuntimeKind = "systemd"
)

// Ref points at one service object in one runtime: a tagged variant,
// exactly one branch set (the one Kind names).
type Ref struct {
	Kind    RuntimeKind
	Systemd *SystemdRef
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

// RuntimeStatus is whether a runtime can be used now.
type RuntimeStatus struct {
	Kind     RuntimeKind
	State    string // RuntimeNotInstalled … RuntimeReady
	Version  string
	Endpoint string // socket or API address, never a credential
	Reason   string
}

// Native is the runtime's own report of an object: a tagged variant.
type Native struct {
	Systemd *SystemdNative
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
}

// Observation is one look at an object; Present=false: the runtime has
// no such object.
type Observation struct {
	Present bool
	Native  Native
	// RunUser is the account the object runs as ("" = not reported).
	RunUser string
	// Artifact is airctl's artifact on the object (a systemd drop-in;
	// nil = none).
	Artifact []byte
}

// Candidate is an object of a runtime that no service may yet name.
// Blocked, when set, says why it cannot be adopted.
type Candidate struct {
	Source  string // unit
	Ref     Ref
	Summary string
	Blocked string
}

// Candidate sources.
const SourceUnit = "unit"

// LogQuery asks for log lines: those after Cursor (a follow), else those
// since Since (unix seconds), else the last Tail lines; MaxBytes bounds
// the text of one answer.
type LogQuery struct {
	Tail     int
	Since    int64
	Cursor   string
	MaxBytes int
}

// LogLine is one log line: when it was written (unix microseconds) and
// its text.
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
	Reason string
}

// The generic reads Capabilities.Read names.
const (
	ReadLogs       = "logs"
	ReadLogsFollow = "logs.follow"
	ReadStats      = "stats"
)

// Capabilities is what can be done with an object now: each lifecycle
// action and each generic read.
type Capabilities struct {
	Ops  map[Action]Support
	Read map[string]Support
}

// Sample is a resource sample of an object: cumulative CPU time,
// memory in use and its limit (0 = none), tasks, bytes read and written,
// network bytes received and sent, and when it was taken (unix seconds).
// A counter the runtime does not keep is -1.
type Sample struct {
	CPUNanos, MemBytes, MemLimit, Pids, IORead, IOWrite, NetRx, NetTx int64
	At                                                                int64
}

// Backend is one runtime (strategy by kind): it reads objects and, for
// the plan executors only, acts on them.
type Backend interface {
	Kind() RuntimeKind
	Probe(ctx context.Context) RuntimeStatus
	// Describe is what the object supports now, given its observation.
	Describe(ctx context.Context, r Ref, o Observation) Capabilities
	Observe(ctx context.Context, r Ref) (Observation, error)
	// Discover lists the runtime's objects (registered or not).
	Discover(ctx context.Context) ([]Candidate, error)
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

// Backends selects the backend of a runtime.
type Backends interface {
	For(k RuntimeKind) (Backend, error)
	// All lists the backends, by kind.
	All() []Backend
}

// BackendSet is the backends by kind, as the composition root picks them.
type BackendSet map[RuntimeKind]Backend

var _ Backends = BackendSet(nil)

// NewBackendSet indexes bs by their kind.
func NewBackendSet(bs ...Backend) BackendSet {
	s := BackendSet{}
	for _, b := range bs {
		s[b.Kind()] = b
	}
	return s
}

// For returns the backend of kind k; an unknown kind is unsupported.
func (s BackendSet) For(k RuntimeKind) (Backend, error) {
	if b, ok := s[k]; ok {
		return b, nil
	}
	return nil, fault.New(fault.Unsupported, "runtime %q is not available on this host", k)
}

// All lists the backends sorted by kind.
func (s BackendSet) All() []Backend {
	out := make([]Backend, 0, len(s))
	for _, k := range slices.Sorted(maps.Keys(s)) {
		out = append(out, s[k])
	}
	return out
}
