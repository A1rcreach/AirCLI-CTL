// Package reconcile compares the desired state of a service (the CTL
// service's records) with what the daemon reports of the machine
// (state.service, state.owned) and returns the drift. It is pure: the
// application layer collects Observed through platform adapters, calls
// Diff, and decides through Permit what a policy lets it do.
package reconcile

import (
	"cmp"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

// Actions a drift item suggests. Only start/stop/enable/disable are ever
// executed by airctl; the others name what a human has to do.
const (
	ActStart       = "start"
	ActStop        = "stop"
	ActEnable      = "enable"
	ActDisable     = "disable"
	ActReinstall   = "reinstall"   // airctl service install (admin decision)
	ActInvestigate = "investigate" // nothing airctl changes on its own
)

// Risk levels.
const (
	RiskLow    = "low"
	RiskMedium = "medium"
	RiskHigh   = "high"
)

// Permissions under the service's policy.
const (
	PermitAuto   = "auto"   // the daemon may run it itself
	PermitApply  = "apply"  // an admin may run it through a plan
	PermitReport = "report" // only reported
)

// Origins of a service record.
const (
	OriginManaged    = "managed"
	OriginAdopted    = "adopted"
	OriginRegistered = "registered"
)

// Desired run states and policies of a service.
const (
	RunRunning   = "running"
	RunStopped   = "stopped"
	PolicyReport = "report"
	PolicyApply  = "apply"
	PolicyAuto   = "auto"
)

// Desired is a service's desired runtime state and correction policy.
type Desired struct {
	State   string `json:"state"`
	Enabled *bool  `json:"enabled"`
	Policy  string `json:"policy"`
}

// Executable reports whether airctl may ever run the action.
func Executable(action string) bool {
	switch action {
	case ActStart, ActStop, ActEnable, ActDisable:
		return true
	}
	return false
}

// Target is the desired side of one service.
type Target struct {
	Name     string
	Origin   string
	Unit     string
	Revision int64
	// Rendered is true for installed managed/adopted services: airctl
	// wrote the unit, so its file, ExecStart and identity are checked.
	Rendered   bool
	UnitDigest string // recorded sha256 of the rendered unit
	// RenderDigest is the sha256 the drop-in renders to now (current
	// contract and secret versions); "" = not rendered.
	RenderDigest string
	ExecStart    []string // expected argv
	// Run identity ("" = not checked) and its resolution (-1 = missing).
	User, Group string
	UID, GID    int64
	Desired     Desired
	Ports       []int // TCP ports the service must listen on (monitor scope)
	// Container is the container a docker service is ("" = not one),
	// ContainerID its recorded identity and Restart its recorded restart
	// policy.
	Container, ContainerID, Restart string
	// Plain: plain managed ops service (the only kind auto may correct).
	Plain bool
}

// Process is a live process.
type Process struct {
	PID      uint32 `json:"pid"`
	UID, GID uint32
	Unit     string // unit of its cgroup ("" = none)
}

// Owner is a process holding a listening socket.
type Owner struct {
	PID  uint32 `json:"pid"` // 0 = unknown (no process found for the socket)
	UID  uint32 // socket owner uid
	Unit string
}

// Unit file observations.
const (
	FilePresent    = "present"
	FileMissing    = "missing"
	FileUnreadable = "unreadable"
)

// Observed is what the system reports for one service.
type Observed struct {
	LoadState, ActiveState, SubState, UnitFileState string
	UnitFile                                        string // Rendered only: present|missing|unreadable
	UnitDigest                                      string
	DropIns                                         []string // unit-specific drop-in files
	ExecStart                                       []string
	User, Group                                     string // unit configuration (D-Bus)
	MainPID                                         uint32
	Process                                         *Process        // nil = no main process or unreadable
	Listeners                                       map[int][]Owner // desired port → owners (empty = not listening)
	// Phase and Reason are the runtime-independent phase the daemon
	// reported (a container's state is read from them).
	Phase, Reason string
	// Replaced is the ID of the container now under the name of an
	// absent one; Restart a container's restart policy.
	Replaced, Restart string
}

// Drift is one difference between desired and observed state.
type Drift struct {
	Field    string `json:"field"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
	Action   string `json:"action"`
	Risk     string `json:"risk"`
	Permit   string `json:"permit"`
	Blocked  string `json:"blocked,omitempty"`
}

func transitional(active string) bool {
	return active == "activating" || active == "deactivating" || active == "reloading" || active == "refreshing"
}

// Diff returns the drift of one service, in a stable order.
func Diff(t Target, o Observed) []Drift {
	var out []Drift
	add := func(field, exp, act, action, risk string) {
		out = append(out, Drift{Field: field, Expected: exp, Actual: act, Action: action, Risk: risk})
	}
	notFound := o.LoadState == "not-found"
	loaded := o.LoadState == "loaded"
	if t.Rendered {
		switch {
		case o.UnitFile == FileMissing:
			add("unit.file", "present", "missing", ActReinstall, RiskHigh)
		case o.UnitFile == FileUnreadable:
			add("unit.file", "present", "unreadable", ActInvestigate, RiskHigh)
		case o.UnitDigest != t.UnitDigest:
			add("unit.file", "sha256:"+short(t.UnitDigest), "sha256:"+short(o.UnitDigest)+" (modified outside airctl)", ActReinstall, RiskHigh)
		// the installed drop-in is airctl's but no longer what the record
		// renders to: the contract changed since install, or a secret was
		// rotated and its re-delivery did not happen (yet)
		case t.RenderDigest != "" && t.RenderDigest != t.UnitDigest:
			add("unit.render", "sha256:"+short(t.RenderDigest), "sha256:"+short(t.UnitDigest)+" (stale contract or secret version)", ActReinstall, RiskMedium)
		}
	}
	if t.Unit != "" && !loaded && !notFound && o.LoadState != "" {
		add("unit.load", "loaded", o.LoadState, ActInvestigate, RiskHigh)
	}
	if t.Unit != "" && notFound && !t.Rendered {
		add("unit", "present", "not-found", ActInvestigate, RiskHigh)
	}
	if t.Rendered && loaded {
		if len(o.DropIns) > 0 {
			add("unit.dropins", "none", strings.Join(o.DropIns, ","), ActInvestigate, RiskHigh)
		}
		if strings.Join(o.ExecStart, "\x00") != strings.Join(t.ExecStart, "\x00") {
			add("exec_start", strings.Join(t.ExecStart, " "), cmp.Or(strings.Join(o.ExecStart, " "), "(none)"), ActInvestigate, RiskHigh)
		}
	}
	if t.User != "" {
		if t.UID < 0 || t.GID < 0 {
			add("run_as.account", t.User+":"+t.Group, "account missing", ActInvestigate, RiskHigh)
		}
		if loaded {
			if o.User != t.User {
				add("run_as.user", t.User, cmp.Or(o.User, "root (User= unset)"), ActInvestigate, RiskHigh)
			}
			if o.Group != t.Group {
				add("run_as.group", t.Group, cmp.Or(o.Group, "(primary group of the user)"), ActInvestigate, RiskHigh)
			}
		}
		if o.Process != nil && t.UID >= 0 && t.GID >= 0 {
			if int64(o.Process.UID) != t.UID {
				add("process.uid", strconv.FormatInt(t.UID, 10)+" ("+t.User+")", fmt.Sprintf("%d (pid %d)", o.Process.UID, o.Process.PID), ActInvestigate, RiskHigh)
			}
			if int64(o.Process.GID) != t.GID {
				add("process.gid", strconv.FormatInt(t.GID, 10)+" ("+t.Group+")", fmt.Sprintf("%d (pid %d)", o.Process.GID, o.Process.PID), ActInvestigate, RiskHigh)
			}
		}
	}
	if t.Unit != "" && loaded && !transitional(o.ActiveState) {
		live := o.ActiveState + "/" + o.SubState
		switch t.Desired.State {
		case RunRunning:
			switch o.ActiveState {
			case "active":
			case "failed":
				add("state", RunRunning, live, ActStart, RiskMedium)
			default:
				add("state", RunRunning, live, ActStart, RiskLow)
			}
		case RunStopped:
			if o.ActiveState == "active" {
				add("state", RunStopped, live, ActStop, RiskMedium)
			}
		}
	}
	if t.Unit != "" && loaded && t.Desired.Enabled != nil {
		fs := o.UnitFileState
		on := fs == "enabled" || fs == "enabled-runtime"
		switch {
		case *t.Desired.Enabled && on:
		case *t.Desired.Enabled && strings.HasPrefix(fs, "masked"):
			add("enabled", "enabled", fs, ActInvestigate, RiskHigh)
		case *t.Desired.Enabled && (fs == "disabled" || fs == "linked" || fs == "linked-runtime"):
			add("enabled", "enabled", fs, ActEnable, RiskLow)
		case *t.Desired.Enabled:
			add("enabled", "enabled", cmp.Or(fs, "unknown"), ActInvestigate, RiskMedium)
		case on:
			add("enabled", "disabled", fs, ActDisable, RiskLow)
		}
	}
	ports := append([]int(nil), t.Ports...)
	sort.Ints(ports)
	for _, p := range ports {
		field := "port:" + strconv.Itoa(p)
		var foreign []string
		for _, ow := range o.Listeners[p] {
			switch {
			case t.Unit == "" || ow.Unit == t.Unit:
				// ours (a registration without a unit accepts any listener)
			case ow.PID == 1 || ow.Unit == "init.scope":
				// systemd holding a socket for activation: neutral
			default:
				foreign = append(foreign, describe(ow))
			}
		}
		exp := "listening (" + cmp.Or(t.Unit, t.Name) + ")"
		switch {
		case len(foreign) > 0:
			add(field, exp, "held by "+strings.Join(foreign, ", "), ActInvestigate, RiskHigh)
		case len(o.Listeners[p]) == 0:
			add(field, exp, "not listening", ActInvestigate, RiskMedium)
		}
	}
	if t.Container != "" {
		containerDrift(t, o, add)
	}
	return decide(t, out)
}

// containerDrift compares a container with its record by its phase: a
// container recreated under the same name (another ID) or removed needs
// a human (adopt or register it again); a restart policy changed outside
// airctl is reported; a stopped or failed container that should run is
// started, a running one that should not is stopped (a paused or
// unhealthy one is investigated).
func containerDrift(t Target, o Observed, add func(field, exp, act, action, risk string)) {
	live := cmp.Or(o.Phase, "unknown")
	if o.Reason != "" {
		live += " (" + o.Reason + ")"
	}
	switch o.Phase {
	case "absent":
		if o.Replaced != "" {
			add("container.id", short(t.ContainerID), short(o.Replaced)+" (recreated under the same name; adopt or register it again)", ActInvestigate, RiskHigh)
			return
		}
		add("container", t.Container, "absent", ActInvestigate, RiskHigh)
		return
	case "", "unknown":
		add("container", "observable", live, ActInvestigate, RiskMedium)
		return
	}
	if o.Restart != t.Restart {
		add("restart_policy", t.Restart, o.Restart, ActInvestigate, RiskMedium)
	}
	if o.Phase == "starting" || o.Phase == "stopping" {
		return
	}
	switch t.Desired.State {
	case RunRunning:
		switch o.Phase {
		case "running":
		case "degraded":
			add("health", "healthy", live, ActInvestigate, RiskMedium)
		case "failed":
			add("state", RunRunning, live, ActStart, RiskMedium)
		case "stopped":
			add("state", RunRunning, live, ActStart, RiskLow)
		default:
			add("state", RunRunning, live, ActInvestigate, RiskMedium)
		}
	case RunStopped:
		if o.Phase != "stopped" && o.Phase != "failed" {
			add("state", RunStopped, live, ActStop, RiskMedium)
		}
	}
}

func describe(o Owner) string {
	if o.PID == 0 {
		return fmt.Sprintf("an unknown process (socket uid %d)", o.UID)
	}
	return fmt.Sprintf("pid %d uid %d (%s)", o.PID, o.UID, cmp.Or(o.Unit, "no unit"))
}

func short(d string) string {
	if len(d) > 12 {
		return d[:12]
	}
	return cmp.Or(d, "none")
}

// decide fills Blocked and Permit. Any high-risk drift blocks start and
// enable: airctl never (re)starts a unit whose file, overrides, command or
// identity it cannot vouch for. Stop/disable stay possible.
func decide(t Target, ds []Drift) []Drift {
	high := ""
	for _, d := range ds {
		if d.Risk == RiskHigh {
			high = d.Field
			break
		}
	}
	for i := range ds {
		d := &ds[i]
		if high != "" && (d.Action == ActStart || d.Action == ActEnable) {
			d.Blocked = "high-risk drift in " + high
		}
		d.Permit = Permit(t, *d)
	}
	return ds
}

// Permit returns what the target's policy allows for one drift item.
// Registrations are never changed; auto is limited to plain managed ops
// services and to low-risk start/enable; everything else needs an admin.
func Permit(t Target, d Drift) string {
	if !Executable(d.Action) || d.Blocked != "" || t.Origin == OriginRegistered {
		return PermitReport
	}
	switch t.Desired.Policy {
	case PolicyAuto:
		if t.Plain && t.Origin == OriginManaged && d.Risk == RiskLow && (d.Action == ActStart || d.Action == ActEnable) {
			return PermitAuto
		}
		return PermitApply
	case PolicyApply:
		return PermitApply
	}
	return PermitReport
}

// Fingerprint is the digest of what a plan was computed from: the record
// revision, the desired state and the observed state without volatile
// process ids. A plan is only applied while every fingerprint matches.
func Fingerprint(t Target, o Observed) string {
	o.MainPID = 0
	if o.Process != nil {
		p := *o.Process
		p.PID = 0
		o.Process = &p
	}
	if o.Listeners != nil {
		l := map[int][]Owner{}
		for port, ows := range o.Listeners {
			c := make([]Owner, len(ows))
			for i, ow := range ows {
				ow.PID = 0
				c[i] = ow
			}
			sort.Slice(c, func(i, j int) bool {
				return c[i].Unit+strconv.Itoa(int(c[i].UID)) < c[j].Unit+strconv.Itoa(int(c[j].UID))
			})
			l[port] = c
		}
		o.Listeners = l
	}
	b, _ := json.Marshal(struct {
		T Target
		O Observed
	}{t, o})
	return sha256hex.Sum(b)
}

// Summary is a one-line description for events.
func Summary(ds []Drift) string {
	parts := make([]string, 0, len(ds))
	for _, d := range ds {
		parts = append(parts, fmt.Sprintf("%s=%s (want %s; %s, %s risk, %s)", d.Field, d.Actual, d.Expected, d.Action, d.Risk, d.Permit))
	}
	return strings.Join(parts, "; ")
}

// Record is what the CTL service knows of one service on the machine: its
// registration, the expectations its contract renders to (ExecStart, run
// identity resolved to ids, -1 = missing; the digest of the installed
// artifact), its desired state and policy, the monitored scope, and
// whether it is a plain managed ops service (the only kind auto corrects).
type Record struct {
	Name, Origin, Unit string
	Revision           int64
	Installed          bool
	InstalledDigest    string
	RenderDigest       string
	ExecStart          []string
	User, Group        string
	UID, GID           int64
	Desired            Desired
	Ports              []int
	// Container, ContainerID and Restart: the recorded container of a
	// docker service.
	Container, ContainerID, Restart string
	Plain                           bool
}

// TargetFrom builds the desired side of a service. Installed managed or
// adopted units are Rendered: their artifact digest, argv and identity
// are checked (a container has no artifact); registrations are checked
// for the identity they name.
func TargetFrom(r Record) Target {
	t := Target{Name: r.Name, Origin: r.Origin, Unit: r.Unit, Revision: r.Revision, UnitDigest: r.InstalledDigest, RenderDigest: r.RenderDigest,
		Desired: r.Desired, Ports: r.Ports, Container: r.Container, ContainerID: r.ContainerID, Restart: r.Restart, UID: -1, GID: -1,
		Rendered: r.Origin != OriginRegistered && r.Installed && r.Unit != "", Plain: r.Plain}
	if t.Rendered {
		t.ExecStart = r.ExecStart
	}
	if r.User != "" && (t.Rendered || r.Origin == OriginRegistered) {
		t.User, t.Group, t.UID, t.GID = r.User, r.Group, r.UID, r.GID
	}
	return t
}

// State is the persisted drift of one service: what was last found,
// since when it has been unchanged, and when it was last checked.
type State struct {
	Service     string
	Fingerprint string // DriftFingerprint of Drift
	Drift       []Drift
	Since       int64
	CheckedAt   int64
}

// DriftFingerprint identifies a drift report: reports with the same
// fingerprint are the same news ("" = no drift).
func DriftFingerprint(ds []Drift) string {
	if len(ds) == 0 {
		return ""
	}
	return sha256hex.Sum([]byte(Summary(ds)))
}
