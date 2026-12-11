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
	PolicyReport = "report" // report only (default)
	PolicyApply  = "apply"  // an admin applies a plan bound to the observed state
	PolicyAuto   = "auto"   // the reconciler corrects (managed plain services only)
)

// Policies lists the valid policies.
var Policies = map[string]bool{PolicyReport: true, PolicyApply: true, PolicyAuto: true}

// Desired is the runtime state reconcile converges to.
type Desired struct {
	State   string `json:"state"`   // running|stopped; "" only for a registration without a unit
	Enabled *bool  `json:"enabled"` // nil = not checked (registrations)
	Policy  string `json:"policy"`  // report|apply|auto
}

// Bool returns a pointer to b (for Desired.Enabled).
func Bool(b bool) *bool { return &b }

func (d *Desired) normalize(origin Origin, hasUnit bool) {
	if d.Policy == "" {
		d.Policy = PolicyReport
	}
	if origin == OriginRegistered && !hasUnit {
		return
	}
	if d.State == "" {
		d.State = RunRunning
	}
	if d.Enabled == nil && origin != OriginRegistered {
		d.Enabled = Bool(true)
	}
}

// Validate checks the desired state for origin. Whether "auto" is allowed
// also depends on the service being plain (see Facts); the use case checks
// that against the classified facts.
func (d Desired) Validate(origin Origin) error {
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
	return nil
}
