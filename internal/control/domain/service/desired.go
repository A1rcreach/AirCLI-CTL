package service

import (
	"fmt"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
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
		return fault.User(fault.Invalid, "err.detail.service.invalid_desired_state_q_running_stopped", map[string]string{"state": fmt.Sprint(d.State)}, "invalid desired state %q (running|stopped)", d.State)
	}
	switch {
	case d.Enabled == nil && enabledRequired(origin, rt):
		return fault.User(fault.Invalid, "err.detail.service.desired_enabled_must_be_set", nil, "desired enabled must be set")
	}
	if rd, ok := runtimes.Of(string(rt)); ok && d.Enabled != nil && !rd.HasEnabled {
		return fault.User(fault.Invalid, "err.detail.service.no_enabled_state", map[string]string{"runtime": string(rt)}, "%s", rd.NoEnabled)
	}
	if !Policies[d.Policy] {
		return fault.User(fault.Invalid, "err.detail.service.invalid_policy_q_report_apply_auto", map[string]string{"policy": fmt.Sprint(d.Policy)}, "invalid policy %q (report|apply|auto)", d.Policy)
	}
	if origin == OriginRegistered && d.Policy != PolicyReport {
		return fault.User(fault.Invalid, "err.detail.service.registered_services_never_changed_aircreach_poli", nil, "registered services are never changed by AirCreach: policy must be report")
	}
	if d.Policy == PolicyAuto && origin != OriginManaged {
		return fault.User(fault.Invalid, "err.detail.service.policy_auto_services_aircreach_renders_itself", nil, "policy auto is only for services AirCreach renders itself (origin managed)")
	}
	return nil
}
