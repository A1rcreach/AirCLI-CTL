package policy

import "slices"

// FieldSet is an explicit result-field projection.
// All=true means every declared field is permitted; All=false means only the
// sorted unique fields in List are permitted (an empty List permits NO fields,
// never all fields).
type FieldSet struct {
	All  bool
	List []string
}

// AllFields returns an unrestricted FieldSet.
func AllFields() FieldSet { return FieldSet{All: true} }

// SomeFields returns a restricted FieldSet containing only the named fields.
func SomeFields(fields ...string) FieldSet {
	return FieldSet{List: set(fields)}
}

// FieldSetFromRule converts a stored rule's omitempty field list: empty means
// unrestricted (AllFields), non-empty means restricted to those exact fields.
func FieldSetFromRule(fields []string) FieldSet {
	if len(fields) == 0 {
		return AllFields()
	}
	return SomeFields(fields...)
}

// Allows reports whether name is included in the projection.
func (f FieldSet) Allows(name string) bool {
	return f.All || slices.Contains(f.List, name)
}

// Slice returns nil when unrestricted, or a clone of the sorted allowed list.
func (f FieldSet) Slice() []string {
	if f.All {
		return nil
	}
	return slices.Clone(f.List)
}

// Union merges two allow-rule FieldSets by union semantics.
// An unrestricted set absorbs any restricted set.
func (f FieldSet) Union(other FieldSet) FieldSet {
	if f.All || other.All {
		return AllFields()
	}
	merged := make([]string, 0, len(f.List)+len(other.List))
	merged = append(merged, f.List...)
	merged = append(merged, other.List...)
	return SomeFields(merged...)
}

// Covers reports whether f is at least as broad as want (for attenuation).
func (f FieldSet) Covers(want FieldSet) bool {
	if f.All {
		return true
	}
	if want.All {
		return false
	}
	for _, name := range want.List {
		if !slices.Contains(f.List, name) {
			return false
		}
	}
	return true
}
