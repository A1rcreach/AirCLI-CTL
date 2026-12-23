// Package matcher provides precompiled RE2 label matchers and generic rule
// evaluation for alert routing, silences, inhibitions, and policy filtering.
package matcher

import (
	"fmt"
	"regexp"
)

// Op is a label comparison operator.
type Op string

const (
	OpEqual    Op = "="
	OpNotEqual Op = "!="
	OpRegex    Op = "=~"
	OpNotRegex Op = "!~"
)

// Labels is a flat key-value label set.
type Labels map[string]string

// Spec is the serializable specification of a single Matcher.
type Spec struct {
	Name  string `json:"name"`
	Op    Op     `json:"op"`
	Value string `json:"value"`
}

// Matcher is a precompiled label predicate.
type Matcher struct {
	name  string
	op    Op
	value string
	re    *regexp.Regexp
}

// Compile validates spec and precompiles any RE2 regular expression.
func Compile(spec Spec) (Matcher, error) {
	if spec.Name == "" {
		return Matcher{}, fmt.Errorf("matcher: empty label name")
	}
	switch spec.Op {
	case OpEqual, OpNotEqual:
		return Matcher{name: spec.Name, op: spec.Op, value: spec.Value}, nil
	case OpRegex, OpNotRegex:
		re, err := regexp.Compile("^(?:" + spec.Value + ")$")
		if err != nil {
			return Matcher{}, fmt.Errorf("matcher: invalid regex %q for %q: %w", spec.Value, spec.Name, err)
		}
		return Matcher{name: spec.Name, op: spec.Op, value: spec.Value, re: re}, nil
	default:
		return Matcher{}, fmt.Errorf("matcher: unknown operator %q", spec.Op)
	}
}

// CompileAll compiles a slice of matcher specs.
func CompileAll(specs []Spec) ([]Matcher, error) {
	out := make([]Matcher, 0, len(specs))
	for _, s := range specs {
		m, err := Compile(s)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

// Spec returns the original serializable specification.
func (m Matcher) Spec() Spec { return Spec{Name: m.name, Op: m.op, Value: m.value} }

// Matches reports whether labels satisfy this matcher.
func (m Matcher) Matches(labels Labels) bool {
	v := labels[m.name]
	switch m.op {
	case OpEqual:
		return v == m.value
	case OpNotEqual:
		return v != m.value
	case OpRegex:
		return m.re != nil && m.re.MatchString(v)
	case OpNotRegex:
		return m.re == nil || !m.re.MatchString(v)
	default:
		return false
	}
}

// MatchesAll reports whether labels satisfy every matcher in ms.
func MatchesAll(ms []Matcher, labels Labels) bool {
	for _, m := range ms {
		if !m.Matches(labels) {
			return false
		}
	}
	return true
}

// Mode controls how Evaluate stops after matching a rule.
type Mode int

const (
	// FirstMatch stops at the first matching rule.
	FirstMatch Mode = iota
	// AllMatch collects every matching rule.
	AllMatch
	// ContinueChain collects matching rules until one has Continue == false.
	ContinueChain
)

// Rule associates a matcher conjunction with a typed payload T.
type Rule[T any] struct {
	Matchers []Matcher
	Continue bool
	Value    T
}

// Evaluate returns the matched rule payloads in order according to mode.
func Evaluate[T any](rules []Rule[T], labels Labels, mode Mode) []T {
	var out []T
	for _, r := range rules {
		if !MatchesAll(r.Matchers, labels) {
			continue
		}
		out = append(out, r.Value)
		switch mode {
		case FirstMatch:
			return out
		case ContinueChain:
			if !r.Continue {
				return out
			}
		}
	}
	return out
}
