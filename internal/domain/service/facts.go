package service

import "sort"

// Facts are what policy and reconcile need to know about a service,
// computed purely from the record, its approvals and the ops identity.
type Facts struct {
	Name      string
	Kind      string
	Origin    Origin
	Backend   BackendKind
	RunUser   string
	RunGroup  string
	Hardening string
	Approvals []string // approval kinds held ("run_as", "sandbox"), sorted
	// Plain: managed, systemd, runs as the ops identity, not kind system,
	// strict hardening, and no approval. Only plain services can be
	// delegated by a plain-only grant or corrected automatically.
	Plain    bool
	Revision int64
}

// Classify computes the facts of a record.
func Classify(r Record, approvals []string, ops Identity) Facts {
	a := append([]string{}, approvals...)
	sort.Strings(a)
	s := r.Spec
	return Facts{
		Name: s.Name, Kind: s.Kind, Origin: r.Origin, Backend: s.Backend, RunUser: s.Run.User, RunGroup: s.Run.Group, Hardening: s.Unit.Hardening,
		Approvals: a, Revision: r.Revision,
		Plain: r.Origin == OriginManaged && s.Backend == BackendSystemd && len(a) == 0 && s.Kind != "system" &&
			s.Run.User == ops.User && s.Run.Group == ops.Group && s.Unit.Hardening == HardeningStrict,
	}
}

// Proposed computes the facts a spec would have once stored with origin
// (approvals carried over from the existing record).
func Proposed(s Spec, origin Origin, approvals []string, revision int64, ops Identity) Facts {
	return Classify(Record{Spec: s, Origin: origin, Revision: revision}, approvals, ops)
}
