package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
)

// FieldSet is an explicit result-field projection on the wire.
//
// JSON encoding:
//
//	{"all":true}              → every field
//	{"list":["id","title"]}   → only the named fields
//	{"list":[]}               → zero fields
//
// A JSON array, a missing object, all:true with a list key, and
// objects that cannot be classified are rejected.
type FieldSet struct {
	All  bool     `json:"all,omitempty"`
	List []string `json:"list,omitempty"`
}

// AllFields returns an unrestricted FieldSet.
func AllFields() FieldSet { return FieldSet{All: true} }

// NoFields returns a FieldSet permitting zero fields.
func NoFields() FieldSet { return FieldSet{} }

// SomeFields returns a restricted FieldSet containing only the named fields.
func SomeFields(fields ...string) FieldSet {
	return FieldSet{List: uniqueSortedFields(fields)}
}

// IsAll reports whether every field is permitted.
func (f FieldSet) IsAll() bool { return f.All }

// IsEmpty reports whether no fields at all are permitted.
func (f FieldSet) IsEmpty() bool {
	return !f.All && len(f.List) == 0
}

// Allows reports whether name is included in the projection.
func (f FieldSet) Allows(name string) bool {
	return f.All || slices.Contains(f.List, name)
}

// Names returns a copy of the explicitly listed field names (nil when All).
func (f FieldSet) Names() []string {
	if f.All {
		return nil
	}
	return slices.Clone(f.List)
}

// Equal reports whether f and other represent the exact same projection.
func (f FieldSet) Equal(other FieldSet) bool {
	if f.All != other.All {
		return false
	}
	if f.All {
		return true
	}
	return slices.Equal(f.List, other.List)
}

// MarshalJSON encodes the three explicit FieldSet states.
// Empty List is always emitted as "list":[] (never omitted, never null).
func (f FieldSet) MarshalJSON() ([]byte, error) {
	if f.All {
		return []byte(`{"all":true}`), nil
	}
	list := f.List
	if list == nil {
		list = []string{}
	}
	return json.Marshal(struct {
		List []string `json:"list"`
	}{List: list})
}

// UnmarshalJSON decodes an explicit FieldSet object.
// JSON arrays and unclassifiable objects are rejected.
func (f *FieldSet) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return fmt.Errorf("api: FieldSet: empty input")
	}
	switch data[0] {
	case '[':
		return fmt.Errorf("api: FieldSet must be a JSON object, not an array")
	case '{':
		// ok
	default:
		return fmt.Errorf("api: FieldSet must be a JSON object")
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("api: FieldSet: %w", err)
	}
	for k := range raw {
		if k != "all" && k != "list" {
			return fmt.Errorf("api: FieldSet: unknown key %q", k)
		}
	}

	allRaw, hasAll := raw["all"]
	listRaw, hasList := raw["list"]
	if !hasAll && !hasList {
		return fmt.Errorf("api: FieldSet requires \"all\" or \"list\"")
	}

	if hasAll {
		var all bool
		if err := json.Unmarshal(allRaw, &all); err != nil {
			return fmt.Errorf("api: FieldSet.all: %w", err)
		}
		if all {
			if hasList {
				return fmt.Errorf("api: FieldSet: all:true must not include list")
			}
			*f = AllFields()
			return nil
		}
		if !hasList {
			return fmt.Errorf("api: FieldSet: all:false requires list")
		}
	}

	if string(bytes.TrimSpace(listRaw)) == "null" {
		return fmt.Errorf("api: FieldSet.list must be an array, not null")
	}
	var list []string
	if err := json.Unmarshal(listRaw, &list); err != nil {
		return fmt.Errorf("api: FieldSet.list: %w", err)
	}
	if len(list) == 0 {
		*f = NoFields()
		return nil
	}
	*f = SomeFields(list...)
	return nil
}

func uniqueSortedFields(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return slices.Compact(out)
}
