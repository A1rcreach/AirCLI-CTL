package service

import (
	"sort"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
)

// Classify computes the facts policy decides on, purely from the record,
// its approvals and the ops identity. Plain: managed systemd service, runs as
// the ops identity, not kind system, strict hardening and no approval;
// only plain services can be delegated by a plain-only grant or corrected
// automatically.
func Classify(r Record, approvals []string, ops Identity) policy.Facts {
	a := append([]string{}, approvals...)
	sort.Strings(a)
	s := r.Spec
	f := policy.Facts{Name: s.Name, Kind: s.Kind, Origin: string(r.Origin), Runtime: string(s.Runtime.Kind), Approvals: a}
	if sd := s.Runtime.Systemd; sd != nil {
		f.RunUser, f.RunGroup, f.Hardening = sd.Run.User, sd.Run.Group, sd.Unit.Hardening
		f.Plain = r.Origin == OriginManaged && len(a) == 0 && s.Kind != "system" &&
			sd.Run.User == ops.User && sd.Run.Group == ops.Group && sd.Unit.Hardening == HardeningStrict
	}
	return f
}

// Proposed computes the facts a spec would have once stored with origin
// (approvals carried over from the existing record).
func Proposed(s Spec, origin Origin, approvals []string, ops Identity) policy.Facts {
	return Classify(Record{Spec: s, Origin: origin}, approvals, ops)
}
