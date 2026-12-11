package service

import "sort"

// Identity is the ops identity plain services run as.
type Identity struct {
	User  string
	Group string
}

// Facts are what policy and reconcile need to know about a service,
// computed purely from the record, its approvals and the ops identity.
type Facts struct {
	Name      string
	Kind      string
	Origin    string
	RunUser   string
	RunGroup  string
	Approvals []string // approval kinds held ("run_as", "sandbox"), sorted
	// Plain: managed, runs as the ops identity, not kind system, and holds
	// no approval. Only plain services can be delegated to a group with a
	// plain-only grant or corrected automatically.
	Plain    bool
	Revision int64
}

// Classify computes the facts of a record.
func Classify(r Record, approvals []string, ops Identity) Facts {
	a := append([]string{}, approvals...)
	sort.Strings(a)
	return Facts{
		Name: r.Name, Kind: r.Kind, Origin: r.Origin, RunUser: r.Spec.User, RunGroup: r.Spec.Group,
		Approvals: a, Revision: r.Revision,
		Plain: r.Origin == OriginManaged && len(a) == 0 && r.Kind != "system" && r.Spec.User == ops.User && r.Spec.Group == ops.Group,
	}
}

// Proposed computes the facts a spec would have once stored by a managed
// create or update (approvals carried over from the existing record).
func Proposed(s Spec, origin string, approvals []string, revision int64, ops Identity) Facts {
	return Classify(Record{Name: s.Name, Kind: s.Kind, Origin: origin, Spec: s, Revision: revision}, approvals, ops)
}
