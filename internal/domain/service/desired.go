package service

import (
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
)

// Desired run states.
const (
	RunRunning = "running"
	RunStopped = "stopped"
)

// Correction policies (what reconcile may do about drift).
const (
	PolicyReport = "report" // report and record events only (default)
	PolicyApply  = "apply"  // an admin applies a plan bound to the observed state
	PolicyAuto   = "auto"   // the daemon runs safe corrections itself
)

// Policies lists the valid policies.
var Policies = map[string]bool{PolicyReport: true, PolicyApply: true, PolicyAuto: true}

// Desired is the declared runtime state of a service. The run identity is
// Spec.User/Spec.Group; everything else reconcile compares lives here.
type Desired struct {
	// State is running|stopped; "" only for a registration without a unit.
	State string `json:"state"`
	// Enabled says whether the unit must be enabled; nil = not checked
	// (registrations only).
	Enabled *bool `json:"enabled"`
	// Ports are TCP ports the service itself must be listening on.
	Ports []int `json:"ports"`
	// DependsOn is reserved: stored and shown, but not enforced, not
	// ordered and not part of drift detection.
	DependsOn []string `json:"depends_on"`
	// Policy is report|apply|auto.
	Policy string `json:"policy"`
}

// Bool returns a pointer to b (for Desired.Enabled).
func Bool(b bool) *bool { return &b }

// Normalize fills defaults for a managed service: running, enabled, report.
func (d *Desired) Normalize() {
	if d.State == "" {
		d.State = RunRunning
	}
	if d.Enabled == nil {
		d.Enabled = Bool(true)
	}
	if d.Policy == "" {
		d.Policy = PolicyReport
	}
	if d.Ports == nil {
		d.Ports = []int{}
	}
	if d.DependsOn == nil {
		d.DependsOn = []string{}
	}
}

// Validate checks the desired state of service name with the given origin.
// Registrations are records of things airctl does not manage: they can
// only be reported on. Whether "auto" is allowed also depends on approvals
// (see Plain); the use case checks that.
func (d Desired) Validate(name, origin string) error {
	switch {
	case d.State == RunRunning || d.State == RunStopped:
	case d.State == "" && origin == OriginRegistered:
	default:
		return &validate.Error{Msg: fmt.Sprintf("invalid desired state %q (running|stopped)", d.State)}
	}
	if d.Enabled == nil && origin != OriginRegistered {
		return &validate.Error{Msg: "desired enabled must be set"}
	}
	if !Policies[d.Policy] {
		return &validate.Error{Msg: fmt.Sprintf("invalid policy %q (report|apply|auto)", d.Policy)}
	}
	if origin == OriginRegistered && d.Policy != PolicyReport {
		return &validate.Error{Msg: "registered services are never changed by airctl: policy must be report"}
	}
	if d.Policy == PolicyAuto && origin != OriginManaged {
		return &validate.Error{Msg: "policy auto is only for services airctl renders itself (origin managed)"}
	}
	if len(d.Ports) > 32 {
		return &validate.Error{Msg: "at most 32 ports"}
	}
	seen := map[int]bool{}
	for _, p := range d.Ports {
		if p < 1 || p > 65535 || seen[p] {
			return &validate.Error{Msg: fmt.Sprintf("invalid or duplicate port %d", p)}
		}
		seen[p] = true
	}
	// depends_on is reserved and not checked for meaning; only bounded
	// so it stays plain printable data.
	if len(d.DependsOn) > 16 {
		return &validate.Error{Msg: "at most 16 depends_on entries"}
	}
	for _, r := range d.DependsOn {
		if r == "" || len(r) > 255 {
			return &validate.Error{Msg: "depends_on entries must be 1..255 bytes"}
		}
		if err := validate.NoControl(r, "depends_on"); err != nil {
			return err
		}
	}
	return nil
}

// Plain reports whether a service is a plain managed ops service: rendered
// by airctl, running as the ops identity, not kind system and without any
// approved exception. Only such services may be operated by non-admins and
// corrected by the auto policy.
func Plain(r Record, approvals int, opsUser, opsGroup string) bool {
	return r.Origin == OriginManaged && approvals == 0 && r.Kind != "system" &&
		r.Spec.User == opsUser && r.Spec.Group == opsGroup
}
