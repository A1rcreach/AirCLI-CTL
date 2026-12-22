package service

import "sort"

// Facts holds the service classification attributes computed purely from a
// service record, its host grants, and the ops identity. Plain means a managed
// systemd service running as the ops identity with strict hardening and no
// privileged grants.
type Facts struct {
	Name      string
	Home      string
	Origin    string
	Runtime   string
	RunUser   string
	RunGroup  string
	Hardening string
	Plain     bool
	Grants    []string
}

// Classify computes the service facts purely from the record, its grants and
// the ops identity.
func Classify(r Record, grants []string, ops Identity) Facts {
	a := append([]string{}, grants...)
	sort.Strings(a)
	s := r.Spec
	f := Facts{Name: s.Name, Home: s.Home, Origin: string(r.Origin), Runtime: string(s.Runtime.Kind), Grants: a}
	if sd := s.Runtime.Systemd; sd != nil {
		f.RunUser, f.RunGroup, f.Hardening = sd.Run.User, sd.Run.Group, sd.Unit.Hardening
		f.Plain = r.Origin == OriginManaged && len(a) == 0 &&
			sd.Run.User == ops.User && sd.Run.Group == ops.Group && sd.Unit.Hardening == HardeningStrict
	}
	return f
}

// Proposed computes the facts a spec would have once stored with origin
// (grants carried over from the existing record).
func Proposed(s Spec, origin Origin, grants []string, ops Identity) Facts {
	return Classify(Record{Spec: s, Origin: origin}, grants, ops)
}
