package service

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Desired run states.
const (
	RunRunning = "running"
	RunStopped = "stopped"
)

// Correction policies (what reconcile may do about drift).
const (
	PolicyReport = "report" // report only (default)
	PolicyApply  = "apply"  // an admin applies a plan bound to the observed state
	PolicyAuto   = "auto"   // the reconciler corrects (managed plain services only)
)

// Policies lists the valid policies.
var Policies = map[string]bool{PolicyReport: true, PolicyApply: true, PolicyAuto: true}

// Desired is the runtime state reconcile converges to.
type Desired struct {
	State   string `json:"state"`   // running|stopped
	Enabled *bool  `json:"enabled"` // nil = not checked (registrations)
	Policy  string `json:"policy"`  // report|apply|auto
}

// Bool returns a pointer to b (for Desired.Enabled).
func Bool(b bool) *bool { return &b }

// enabledRequired: a managed or adopted service on a runtime with an
// enabled state (a unit) declares it; a registered one's is checked only
// when given; a runtime without one (a container: its restart policy
// decides; a workload) never has it (internal/runtimes).
func enabledRequired(origin Origin, rt RuntimeKind) bool {
	return runtimes.EnabledRequired(string(origin), string(rt))
}

func (d *Desired) normalize(origin Origin, rt RuntimeKind) {
	if d.Policy == "" {
		d.Policy = PolicyReport
	}
	if d.State == "" {
		d.State = RunRunning
	}
	if d.Enabled == nil && enabledRequired(origin, rt) {
		d.Enabled = Bool(true)
	}
}

// Validate checks the desired state of a service of origin on runtime
// rt. Whether "auto" is allowed also depends on the service being plain
// (see Facts); the use case checks that against the classified facts.
func (d Desired) Validate(origin Origin, rt RuntimeKind) error {
	switch {
	case d.State == RunRunning || d.State == RunStopped:
	default:
		return validate.Invalid("invalid desired state %q (running|stopped)", d.State)
	}
	switch {
	case d.Enabled == nil && enabledRequired(origin, rt):
		return validate.Invalid("desired enabled must be set")
	}
	if rd, ok := runtimes.Of(string(rt)); ok && d.Enabled != nil && !rd.HasEnabled {
		return validate.Invalid("%s", rd.NoEnabled)
	}
	if !Policies[d.Policy] {
		return validate.Invalid("invalid policy %q (report|apply|auto)", d.Policy)
	}
	if origin == OriginRegistered && d.Policy != PolicyReport {
		return validate.Invalid("registered services are never changed by AirCreach: policy must be report")
	}
	if d.Policy == PolicyAuto && origin != OriginManaged {
		return validate.Invalid("policy auto is only for services AirCreach renders itself (origin managed)")
	}
	return nil
}
