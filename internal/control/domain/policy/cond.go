package policy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

const (
	maxCondDepth = 8
	maxCondNodes = 64
)

// TriState is the Kleene three-valued logic truth value.
type TriState uint8

const (
	TriFalse TriState = iota
	TriUnknown
	TriTrue
)

// ExprKind is the static type of an expression.
type ExprKind uint8

const (
	KindInvalid ExprKind = iota
	KindString
	KindInt
	KindBool
	KindStringSet
)

func (k ExprKind) String() string {
	switch k {
	case KindString:
		return "string"
	case KindInt:
		return "int"
	case KindBool:
		return "bool"
	case KindStringSet:
		return "string_set"
	default:
		return "invalid"
	}
}

// Expr is a strictly typed operand: either a named attribute reference or a
// typed literal (string, int64, or bool). Exactly one form is set.
type Expr struct {
	Ref  string  `json:"ref,omitempty"`
	Str  *string `json:"str,omitempty"`
	Int  *int64  `json:"int,omitempty"`
	Bool *bool   `json:"bool,omitempty"`
}

// RefExpr builds a reference expression.
func RefExpr(ref string) Expr { return Expr{Ref: ref} }

// StrExpr builds a string literal expression (spaces and arbitrary text allowed).
func StrExpr(s string) Expr { return Expr{Str: &s} }

// IntExpr builds an integer literal expression.
func IntExpr(n int64) Expr { return Expr{Int: &n} }

// BoolExpr builds a boolean literal expression.
func BoolExpr(b bool) Expr { return Expr{Bool: &b} }

func (e Expr) isRef() bool { return e.Ref != "" }

func (e Expr) isResourceRef() bool { return strings.HasPrefix(e.Ref, "resource.") }

func (e Expr) kind() (ExprKind, error) {
	n := 0
	var k ExprKind
	if e.Ref != "" {
		n++
		var err error
		k, err = refKind(e.Ref)
		if err != nil {
			return KindInvalid, err
		}
	}
	if e.Str != nil {
		n++
		k = KindString
	}
	if e.Int != nil {
		n++
		k = KindInt
	}
	if e.Bool != nil {
		n++
		k = KindBool
	}
	if n != 1 {
		return KindInvalid, fmt.Errorf("expression must set exactly one of ref, str, int, bool")
	}
	return k, nil
}

func refKind(ref string) (ExprKind, error) {
	if strings.ContainsAny(ref, " \t\n\r") {
		return KindInvalid, fmt.Errorf("invalid reference %q", ref)
	}
	switch {
	case ref == "subject.groups":
		return KindStringSet, nil
	case ref == "subject.user", ref == "subject.host", ref == "context.via", ref == "context.node":
		return KindString, nil
	case ref == "context.now":
		return KindInt, nil
	case strings.HasPrefix(ref, "subject.") && validate.AttrKey(strings.TrimPrefix(ref, "subject.")):
		return KindString, nil
	case strings.HasPrefix(ref, "resource.") && validate.AttrKey(strings.TrimPrefix(ref, "resource.")):
		return KindString, nil
	default:
		return KindInvalid, fmt.Errorf("unknown condition reference %q", ref)
	}
}

// Cond is one node of a finite, strictly typed condition tree.
// Exactly one form is set:
//   - Boolean combinators: all, any, not
//   - Scalar comparisons: eq, ne, prefix, in, lt, gt, le, ge, exists
//   - Set comparisons: contains, intersects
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

// Cmp compares two typed expressions.
type Cmp struct {
	Left  Expr `json:"left"`
	Right Expr `json:"right"`
}

// InCmp checks membership of a scalar in a string list (in), or intersection
// of a string set with a string list (intersects).
type InCmp struct {
	Left  Expr     `json:"left"`
	Right []string `json:"right"`
}

// Convenience constructors.
func EqStr(ref, val string) Cond { return Cond{Eq: &Cmp{Left: RefExpr(ref), Right: StrExpr(val)}} }
func EqRef(left, right string) Cond {
	return Cond{Eq: &Cmp{Left: RefExpr(left), Right: RefExpr(right)}}
}
func NeStr(ref, val string) Cond { return Cond{Ne: &Cmp{Left: RefExpr(ref), Right: StrExpr(val)}} }
func PrefixStr(ref, prefix string) Cond {
	return Cond{Prefix: &Cmp{Left: RefExpr(ref), Right: StrExpr(prefix)}}
}
func InStr(ref string, vals ...string) Cond {
	return Cond{In: &InCmp{Left: RefExpr(ref), Right: set(vals)}}
}
func ExistsRef(ref string) Cond      { return Cond{Exists: ref} }
func LtInt(ref string, n int64) Cond { return Cond{Lt: &Cmp{Left: RefExpr(ref), Right: IntExpr(n)}} }
func GtInt(ref string, n int64) Cond { return Cond{Gt: &Cmp{Left: RefExpr(ref), Right: IntExpr(n)}} }
func LeInt(ref string, n int64) Cond { return Cond{Le: &Cmp{Left: RefExpr(ref), Right: IntExpr(n)}} }
func GeInt(ref string, n int64) Cond { return Cond{Ge: &Cmp{Left: RefExpr(ref), Right: IntExpr(n)}} }
func ContainsStr(ref, val string) Cond {
	return Cond{Contains: &Cmp{Left: RefExpr(ref), Right: StrExpr(val)}}
}
func IntersectsStr(ref string, vals ...string) Cond {
	return Cond{Intersects: &InCmp{Left: RefExpr(ref), Right: set(vals)}}
}
func NotCond(c Cond) Cond     { return Cond{Not: &c} }
func AllCond(cs ...Cond) Cond { return Cond{All: cs} }
func AnyCond(cs ...Cond) Cond { return Cond{Any: cs} }

// CheckCond validates structure, depth/node bounds, and static types.
func CheckCond(c Cond) error {
	nodes := 0
	return checkCondAt(c, 1, &nodes)
}

func checkCondAt(c Cond, depth int, nodes *int) error {
	if depth > maxCondDepth {
		return fmt.Errorf("condition tree deeper than %d", maxCondDepth)
	}
	*nodes++
	if *nodes > maxCondNodes {
		return fmt.Errorf("condition tree larger than %d nodes", maxCondNodes)
	}
	n := 0
	for _, set := range []bool{
		len(c.All) > 0, len(c.Any) > 0, c.Not != nil,
		c.Eq != nil, c.Ne != nil, c.Prefix != nil, c.In != nil,
		c.Lt != nil, c.Gt != nil, c.Le != nil, c.Ge != nil,
		c.Exists != "", c.Contains != nil, c.Intersects != nil,
	} {
		if set {
			n++
		}
	}
	if n != 1 {
		return fmt.Errorf("condition must set exactly one operator")
	}
	switch {
	case len(c.All) > 0:
		for _, x := range c.All {
			if err := checkCondAt(x, depth+1, nodes); err != nil {
				return err
			}
		}
	case len(c.Any) > 0:
		for _, x := range c.Any {
			if err := checkCondAt(x, depth+1, nodes); err != nil {
				return err
			}
		}
	case c.Not != nil:
		return checkCondAt(*c.Not, depth+1, nodes)
	case c.Eq != nil:
		return checkSameScalar(c.Eq, "eq")
	case c.Ne != nil:
		return checkSameScalar(c.Ne, "ne")
	case c.Prefix != nil:
		lk, rk, err := checkPair(c.Prefix)
		if err != nil {
			return err
		}
		if lk != KindString || rk != KindString {
			return fmt.Errorf("prefix requires string operands, got %s and %s", lk, rk)
		}
		if isOpaqueIdentityRef(c.Prefix.Left) || isOpaqueIdentityRef(c.Prefix.Right) {
			return fmt.Errorf("prefix is not allowed on opaque node identity context.node (use eq, ne, or in)")
		}
	case c.Lt != nil, c.Gt != nil, c.Le != nil, c.Ge != nil:
		cmp := c.Lt
		op := "lt"
		if c.Gt != nil {
			cmp, op = c.Gt, "gt"
		} else if c.Le != nil {
			cmp, op = c.Le, "le"
		} else if c.Ge != nil {
			cmp, op = c.Ge, "ge"
		}
		lk, rk, err := checkPair(cmp)
		if err != nil {
			return err
		}
		if lk != rk || (lk != KindString && lk != KindInt) {
			return fmt.Errorf("%s requires matching string or int operands, got %s and %s", op, lk, rk)
		}
		if isOpaqueIdentityRef(cmp.Left) || isOpaqueIdentityRef(cmp.Right) {
			return fmt.Errorf("%s is not allowed on opaque node identity context.node (use eq, ne, or in)", op)
		}
	case c.In != nil:
		lk, err := c.In.Left.kind()
		if err != nil {
			return err
		}
		if lk != KindString {
			return fmt.Errorf("in requires scalar string operand, got %s (use intersects for sets)", lk)
		}
		if len(c.In.Right) == 0 {
			return fmt.Errorf("in requires at least one value")
		}
	case c.Exists != "":
		if _, err := refKind(c.Exists); err != nil {
			return err
		}
	case c.Contains != nil:
		lk, rk, err := checkPair(c.Contains)
		if err != nil {
			return err
		}
		if lk != KindStringSet || rk != KindString {
			return fmt.Errorf("contains requires (string_set, string), got (%s, %s)", lk, rk)
		}
	case c.Intersects != nil:
		lk, err := c.Intersects.Left.kind()
		if err != nil {
			return err
		}
		if lk != KindStringSet {
			return fmt.Errorf("intersects requires string_set operand, got %s", lk)
		}
		if len(c.Intersects.Right) == 0 {
			return fmt.Errorf("intersects requires at least one value")
		}
	}
	return nil
}

func checkPair(cmp *Cmp) (ExprKind, ExprKind, error) {
	lk, err := cmp.Left.kind()
	if err != nil {
		return KindInvalid, KindInvalid, err
	}
	rk, err := cmp.Right.kind()
	if err != nil {
		return KindInvalid, KindInvalid, err
	}
	return lk, rk, nil
}

func checkSameScalar(cmp *Cmp, op string) error {
	lk, rk, err := checkPair(cmp)
	if err != nil {
		return err
	}
	if lk == KindStringSet || rk == KindStringSet {
		return fmt.Errorf("%s does not accept string_set (use contains or intersects)", op)
	}
	if lk != rk {
		return fmt.Errorf("%s requires matching types, got %s and %s", op, lk, rk)
	}
	return nil
}

// Holds reports whether the condition evaluates to TriTrue for a single resource.
func (c Cond) Holds(r Request, attrs map[string]string) bool {
	return c.Eval(r, attrs) == TriTrue
}

// Eval evaluates the condition using strict Kleene K3 three-valued logic.
// Missing attributes yield TriUnknown (fail-closed at the top level, including under not).
func (c Cond) Eval(r Request, attrs map[string]string) TriState {
	return c.evalWith(r, attrs, false)
}

// EvalCollection partially evaluates the condition for a collection-open request
// where item attributes are not yet known: every resource.* reference yields
// TriUnknown while subject.* and context.* evaluate normally.
func (c Cond) EvalCollection(r Request) TriState {
	return c.evalWith(r, nil, true)
}

func (c Cond) evalWith(r Request, attrs map[string]string, collection bool) TriState {
	switch {
	case len(c.All) > 0:
		// Kleene K3 conjunction: ANY TriFalse forces TriFalse regardless of order.
		unknown := false
		for _, x := range c.All {
			switch x.evalWith(r, attrs, collection) {
			case TriFalse:
				return TriFalse
			case TriUnknown:
				unknown = true
			}
		}
		if unknown {
			return TriUnknown
		}
		return TriTrue
	case len(c.Any) > 0:
		// Kleene K3 disjunction: ANY TriTrue forces TriTrue regardless of order.
		unknown := false
		for _, x := range c.Any {
			switch x.evalWith(r, attrs, collection) {
			case TriTrue:
				return TriTrue
			case TriUnknown:
				unknown = true
			}
		}
		if unknown {
			return TriUnknown
		}
		return TriFalse
	case c.Not != nil:
		switch c.Not.evalWith(r, attrs, collection) {
		case TriTrue:
			return TriFalse
		case TriFalse:
			return TriTrue
		default:
			return TriUnknown
		}
	case c.Eq != nil:
		return evalEq(c.Eq, r, attrs, collection, false)
	case c.Ne != nil:
		return evalEq(c.Ne, r, attrs, collection, true)
	case c.Prefix != nil:
		if isOpaqueIdentityRef(c.Prefix.Left) || isOpaqueIdentityRef(c.Prefix.Right) {
			return TriUnknown
		}
		l, lok := resolveString(c.Prefix.Left, r, attrs, collection)
		ri, rok := resolveString(c.Prefix.Right, r, attrs, collection)
		if !lok || !rok {
			return TriUnknown
		}
		return fromBool(ri != "" && strings.HasPrefix(l, ri))
	case c.In != nil:
		l, lok := resolveString(c.In.Left, r, attrs, collection)
		if !lok {
			return TriUnknown
		}
		return fromBool(slices.Contains(c.In.Right, l))
	case c.Exists != "":
		if collection && strings.HasPrefix(c.Exists, "resource.") {
			return TriUnknown
		}
		if c.Exists == "subject.groups" {
			return fromBool(len(r.Subject.Groups) > 0)
		}
		if c.Exists == "context.now" {
			return TriTrue
		}
		v, ok := resolveString(RefExpr(c.Exists), r, attrs, collection)
		if !ok {
			return TriFalse
		}
		return fromBool(v != "")
	case c.Contains != nil:
		s, sok := resolveSet(c.Contains.Left, r, collection)
		v, vok := resolveString(c.Contains.Right, r, attrs, collection)
		if !sok || !vok {
			return TriUnknown
		}
		return fromBool(slices.Contains(s, v))
	case c.Intersects != nil:
		s, sok := resolveSet(c.Intersects.Left, r, collection)
		if !sok {
			return TriUnknown
		}
		for _, g := range s {
			if slices.Contains(c.Intersects.Right, g) {
				return TriTrue
			}
		}
		return TriFalse
	case c.Lt != nil:
		return evalOrder(c.Lt, r, attrs, collection, func(n int) bool { return n < 0 })
	case c.Gt != nil:
		return evalOrder(c.Gt, r, attrs, collection, func(n int) bool { return n > 0 })
	case c.Le != nil:
		return evalOrder(c.Le, r, attrs, collection, func(n int) bool { return n <= 0 })
	case c.Ge != nil:
		return evalOrder(c.Ge, r, attrs, collection, func(n int) bool { return n >= 0 })
	}
	return TriUnknown
}

func fromBool(b bool) TriState {
	if b {
		return TriTrue
	}
	return TriFalse
}

func evalEq(cmp *Cmp, r Request, attrs map[string]string, collection, negate bool) TriState {
	lk, err := cmp.Left.kind()
	if err != nil {
		return TriUnknown
	}
	var eq bool
	switch lk {
	case KindString:
		lv, lok := resolveString(cmp.Left, r, attrs, collection)
		rv, rok := resolveString(cmp.Right, r, attrs, collection)
		if !lok || !rok {
			return TriUnknown
		}
		eq = lv == rv
	case KindInt:
		lv, lok := resolveInt(cmp.Left, r)
		rv, rok := resolveInt(cmp.Right, r)
		if !lok || !rok {
			return TriUnknown
		}
		eq = lv == rv
	case KindBool:
		lv, lok := resolveBool(cmp.Left)
		rv, rok := resolveBool(cmp.Right)
		if !lok || !rok {
			return TriUnknown
		}
		eq = lv == rv
	default:
		return TriUnknown
	}
	if negate {
		return fromBool(!eq)
	}
	return fromBool(eq)
}

func evalOrder(cmp *Cmp, r Request, attrs map[string]string, collection bool, pred func(int) bool) TriState {
	if isOpaqueIdentityRef(cmp.Left) || isOpaqueIdentityRef(cmp.Right) {
		return TriUnknown
	}
	lk, err := cmp.Left.kind()
	if err != nil {
		return TriUnknown
	}
	switch lk {
	case KindInt:
		lv, lok := resolveInt(cmp.Left, r)
		rv, rok := resolveInt(cmp.Right, r)
		if !lok || !rok {
			return TriUnknown
		}
		switch {
		case lv < rv:
			return fromBool(pred(-1))
		case lv > rv:
			return fromBool(pred(1))
		default:
			return fromBool(pred(0))
		}
	case KindString:
		lv, lok := resolveString(cmp.Left, r, attrs, collection)
		rv, rok := resolveString(cmp.Right, r, attrs, collection)
		if !lok || !rok {
			return TriUnknown
		}
		return fromBool(pred(strings.Compare(lv, rv)))
	default:
		return TriUnknown
	}
}

func resolveString(e Expr, r Request, attrs map[string]string, collection bool) (string, bool) {
	if e.Str != nil {
		return *e.Str, true
	}
	if e.Ref == "" {
		return "", false
	}
	if collection && e.isResourceRef() {
		return "", false
	}
	switch {
	case e.Ref == "subject.user":
		return r.Subject.User, r.Subject.User != ""
	case e.Ref == "subject.host":
		return r.Subject.Host, r.Subject.Host != ""
	case e.Ref == "context.via":
		return r.Context.Via, r.Context.Via != ""
	case e.Ref == "context.node":
		return r.Context.Node, r.Context.Node != ""
	case strings.HasPrefix(e.Ref, "subject."):
		key := strings.TrimPrefix(e.Ref, "subject.")
		v, ok := r.Subject.Attrs[key]
		return v, ok
	case strings.HasPrefix(e.Ref, "resource."):
		key := strings.TrimPrefix(e.Ref, "resource.")
		v, ok := attrs[key]
		return v, ok
	default:
		return "", false
	}
}

func resolveInt(e Expr, r Request) (int64, bool) {
	if e.Int != nil {
		return *e.Int, true
	}
	if e.Ref == "context.now" {
		return r.Context.Now, true
	}
	return 0, false
}

func resolveBool(e Expr) (bool, bool) {
	if e.Bool != nil {
		return *e.Bool, true
	}
	return false, false
}

func resolveSet(e Expr, r Request, _ bool) ([]string, bool) {
	if e.Ref == "subject.groups" {
		return r.Subject.Groups, true
	}
	return nil, false
}

func canonCond(c Cond) Cond {
	out := c
	if len(c.All) > 0 {
		out.All = make([]Cond, len(c.All))
		for i, x := range c.All {
			out.All[i] = canonCond(x)
		}
	}
	if len(c.Any) > 0 {
		out.Any = make([]Cond, len(c.Any))
		for i, x := range c.Any {
			out.Any[i] = canonCond(x)
		}
	}
	if c.Not != nil {
		n := canonCond(*c.Not)
		out.Not = &n
	}
	if c.In != nil {
		in := *c.In
		in.Right = set(in.Right)
		out.In = &in
	}
	if c.Intersects != nil {
		in := *c.Intersects
		in.Right = set(in.Right)
		out.Intersects = &in
	}
	return out
}

// flattenConj flattens top-level All nodes into a slice of conjuncts.
func flattenConj(conds []Cond) []Cond {
	var out []Cond
	for _, c := range conds {
		if len(c.All) > 0 {
			out = append(out, flattenConj(c.All)...)
			continue
		}
		out = append(out, c)
	}
	return out
}

// isOpaqueIdentityRef reports whether e names an opaque node identity that
// may only be compared with exact identity operators (eq, ne, in, exists).
func isOpaqueIdentityRef(e Expr) bool { return e.Ref == "context.node" }

// hasDisallowedNodeOp reports whether c contains any non-exact operator
// (prefix, lt, gt, le, ge) on context.node. Legacy stored rules failing this
// check fail closed: allow rules never match, deny rules always deny.
func hasDisallowedNodeOp(c Cond) bool {
	for _, x := range c.All {
		if hasDisallowedNodeOp(x) {
			return true
		}
	}
	for _, x := range c.Any {
		if hasDisallowedNodeOp(x) {
			return true
		}
	}
	if c.Not != nil && hasDisallowedNodeOp(*c.Not) {
		return true
	}
	for _, cmp := range []*Cmp{c.Prefix, c.Lt, c.Gt, c.Le, c.Ge} {
		if cmp != nil && (isOpaqueIdentityRef(cmp.Left) || isOpaqueIdentityRef(cmp.Right)) {
			return true
		}
	}
	return false
}

// ruleHasDisallowedNodeOp reports whether any condition in ru.When uses a
// non-exact operator on context.node.
func ruleHasDisallowedNodeOp(ru Rule) bool {
	for _, c := range ru.When {
		if hasDisallowedNodeOp(c) {
			return true
		}
	}
	return false
}

// NormalizeLocalNode returns a copy of rules with the exact "local" alias for
// context.node resolved to localID in exact identity operators (eq, ne, in).
// It never rewrites empty strings or ordering/prefix/set operators, so stored
// rules keep their declared intent across Hub enable/disable transitions.
func NormalizeLocalNode(rules []Rule, localID string) []Rule {
	if localID == "" || localID == "local" || len(rules) == 0 {
		return rules
	}
	out := make([]Rule, len(rules))
	for i, r := range rules {
		out[i] = r
		if len(r.When) > 0 {
			out[i].When = make([]Cond, len(r.When))
			for j, c := range r.When {
				out[i].When[j] = normLocalCond(c, localID)
			}
		}
	}
	return out
}

func normLocalCond(c Cond, localID string) Cond {
	out := c
	if len(c.All) > 0 {
		out.All = make([]Cond, len(c.All))
		for i, x := range c.All {
			out.All[i] = normLocalCond(x, localID)
		}
	}
	if len(c.Any) > 0 {
		out.Any = make([]Cond, len(c.Any))
		for i, x := range c.Any {
			out.Any[i] = normLocalCond(x, localID)
		}
	}
	if c.Not != nil {
		n := normLocalCond(*c.Not, localID)
		out.Not = &n
	}
	out.Eq = normLocalCmp(c.Eq, localID)
	out.Ne = normLocalCmp(c.Ne, localID)
	if c.In != nil && c.In.Left.Ref == "context.node" {
		in := *c.In
		in.Right = make([]string, len(c.In.Right))
		for i, v := range c.In.Right {
			if v == "local" {
				in.Right[i] = localID
			} else {
				in.Right[i] = v
			}
		}
		out.In = &in
	}
	return out
}

func normLocalCmp(c *Cmp, localID string) *Cmp {
	if c == nil {
		return nil
	}
	out := *c
	if c.Right.Ref == "context.node" && c.Left.Str != nil && *c.Left.Str == "local" {
		v := localID
		out.Left.Str = &v
	}
	if c.Left.Ref == "context.node" && c.Right.Str != nil && *c.Right.Str == "local" {
		v := localID
		out.Right.Str = &v
	}
	return &out
}
