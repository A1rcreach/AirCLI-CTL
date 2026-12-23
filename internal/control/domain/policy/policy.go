// Package policy defines the control plane's pure authorization policy value
// types (L1): rules, typed condition trees, explicit three-state field
// projections, and validity windows. It carries zero dependency on any
// external authorization engine so L2 ports and L3 storage stay insulated.
package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
)

// Effect is the polarity of a policy rule.
type Effect string

const (
	EffectAllow Effect = "allow"
	EffectDeny  Effect = "deny"
)

// Window is a validity interval in unix seconds (0 = unbounded on that side).
type Window struct {
	NotBefore int64 `json:"not_before,omitempty"`
	NotAfter  int64 `json:"not_after,omitempty"`
}

// Active reports whether w is active at unix timestamp now.
func (w Window) Active(now int64) bool {
	if w.NotBefore > 0 && now < w.NotBefore {
		return false
	}
	if w.NotAfter > 0 && now >= w.NotAfter {
		return false
	}
	return true
}

// FieldSet is an explicit three-state result-field projection stored on rules.
//
// JSON encoding:
//
//	{"all":true}            → every field
//	{"list":["a","b"]}      → only the named fields
//	{"list":[]}             → zero fields
type FieldSet struct {
	All  bool     `json:"all,omitempty"`
	List []string `json:"list,omitempty"`
}

// AllFields returns an unrestricted FieldSet.
func AllFields() FieldSet { return FieldSet{All: true} }

// NoFields returns a FieldSet permitting zero fields.
func NoFields() FieldSet { return FieldSet{} }

// SomeFields returns a restricted FieldSet containing the sorted unique names.
func SomeFields(fields ...string) FieldSet {
	return FieldSet{List: uniqueSorted(fields)}
}

// IsAll reports whether all fields are permitted.
func (f FieldSet) IsAll() bool { return f.All }

// IsEmpty reports whether zero fields are permitted.
func (f FieldSet) IsEmpty() bool { return !f.All && len(f.List) == 0 }

// Allows reports whether name is included in the projection.
func (f FieldSet) Allows(name string) bool { return f.All || slices.Contains(f.List, name) }

// Names returns a copy of the listed field names (nil when All).
func (f FieldSet) Names() []string {
	if f.All {
		return nil
	}
	return slices.Clone(f.List)
}

// MarshalJSON encodes all three states explicitly.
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

// UnmarshalJSON strictly decodes an explicit FieldSet JSON object.
func (f *FieldSet) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' {
		return fmt.Errorf("policy: FieldSet must be a JSON object")
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("policy: FieldSet: %w", err)
	}
	for k := range raw {
		if k != "all" && k != "list" {
			return fmt.Errorf("policy: FieldSet: unknown key %q", k)
		}
	}
	allRaw, hasAll := raw["all"]
	listRaw, hasList := raw["list"]
	if !hasAll && !hasList {
		return fmt.Errorf("policy: FieldSet requires \"all\" or \"list\"")
	}
	if hasAll {
		var all bool
		if err := json.Unmarshal(allRaw, &all); err != nil {
			return fmt.Errorf("policy: FieldSet.all: %w", err)
		}
		if all {
			if hasList {
				return fmt.Errorf("policy: FieldSet: all:true must not include list")
			}
			*f = AllFields()
			return nil
		}
		if !hasList {
			return fmt.Errorf("policy: FieldSet: all:false requires list")
		}
	}
	if string(bytes.TrimSpace(listRaw)) == "null" {
		return fmt.Errorf("policy: FieldSet.list must be an array, not null")
	}
	var list []string
	if err := json.Unmarshal(listRaw, &list); err != nil {
		return fmt.Errorf("policy: FieldSet.list: %w", err)
	}
	if len(list) == 0 {
		*f = NoFields()
		return nil
	}
	*f = SomeFields(list...)
	return nil
}

// Expr is a strictly typed operand: either a reference or a typed literal.
type Expr struct {
	Ref  string  `json:"ref,omitempty"`
	Str  *string `json:"str,omitempty"`
	Int  *int64  `json:"int,omitempty"`
	Bool *bool   `json:"bool,omitempty"`
}

// Cmp compares two typed expressions.
type Cmp struct {
	Left  Expr `json:"left"`
	Right Expr `json:"right"`
}

// InCmp checks scalar membership (in) or set intersection (intersects).
type InCmp struct {
	Left  Expr     `json:"left"`
	Right []string `json:"right"`
}

// Cond is one node of a finite, strictly typed condition AST.
type Cond struct {
	All        []Cond `json:"all,omitempty"`
	Any        []Cond `json:"any,omitempty"`
	Not        *Cond  `json:"not,omitempty"`
	Eq         *Cmp   `json:"eq,omitempty"`
	Ne         *Cmp   `json:"ne,omitempty"`
	Prefix     *Cmp   `json:"prefix,omitempty"`
	In         *InCmp `json:"in,omitempty"`
	Lt         *Cmp   `json:"lt,omitempty"`
	Gt         *Cmp   `json:"gt,omitempty"`
	Le         *Cmp   `json:"le,omitempty"`
	Ge         *Cmp   `json:"ge,omitempty"`
	Exists     string `json:"exists,omitempty"`
	Contains   *Cmp   `json:"contains,omitempty"`
	Intersects *InCmp `json:"intersects,omitempty"`
}

// Rule is one stored allow or deny statement over action patterns.
type Rule struct {
	Effect  Effect   `json:"effect"`
	Actions []string `json:"actions"`
	When    []Cond   `json:"when,omitempty"`
	Fields  FieldSet `json:"fields"`
}

// UnmarshalJSON requires an explicit fields object on every stored rule.
func (r *Rule) UnmarshalJSON(data []byte) error {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(data, &keys); err != nil {
		return err
	}
	if _, ok := keys["fields"]; !ok {
		return fmt.Errorf("policy: rule missing required \"fields\" object")
	}
	type plainRule Rule
	var p plainRule
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	*r = Rule(p)
	return nil
}

func uniqueSorted(in []string) []string {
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
