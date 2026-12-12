package service

import (
	"sort"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
)

// Classify computes the facts policy decides on, purely from the record,
// its approvals and the ops identity. Plain: managed, systemd, runs as
// the ops identity, not kind system, strict hardening and no approval;
// only plain services can be delegated by a plain-only grant or corrected
// automatically.
func Classify(r Record, approvals []string, ops Identity) policy.Facts {
	a := append([]string{}, approvals...)
	sort.Strings(a)
	s := r.Spec
	return policy.Facts{
		Name: s.Name, Kind: s.Kind, Origin: string(r.Origin), Backend: string(s.Backend), RunUser: s.Run.User, RunGroup: s.Run.Group,
		Hardening: s.Unit.Hardening, Approvals: a,
		Plain: r.Origin == OriginManaged && s.Backend == BackendSystemd && len(a) == 0 && s.Kind != "system" &&
			s.Run.User == ops.User && s.Run.Group == ops.Group && s.Unit.Hardening == HardeningStrict,
	}
}

// Proposed computes the facts a spec would have once stored with origin
// (approvals carried over from the existing record).
func Proposed(s Spec, origin Origin, approvals []string, ops Identity) policy.Facts {
	return Classify(Record{Spec: s, Origin: origin}, approvals, ops)
}
