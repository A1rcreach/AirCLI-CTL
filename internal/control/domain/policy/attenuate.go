package policy

import (
	"slices"
	"strings"
)

// Covers reports whether the caller's applicable grants cover every allow rule
// being delegated for the target validity window and context.
//
// Invariants enforced (polynomial time, zero Cartesian expansion):
//  1. Time-window monotonicity: only grants whose Window covers target participate.
//  2. Conditional deny awareness: a held deny blocks delegation unless it is
//     provably disjoint from the requested condition.
//  3. Field projection monotonicity: FieldSet.Covers (All covers subsets; empty
//     subset never acts as All).
//  4. Single-axis union coverage: multiple allow rules agreeing on all other
//     constraints may jointly cover a finite `in` set on one attribute axis.
func Covers(subject Subject, held []Grant, metas map[string]OpMeta, rules []Rule, target Window, via string) error {
	eligible := make([]Grant, 0, len(held))
	for _, g := range applicable(subject, held) {
		if g.Window().Covers(target) {
			eligible = append(eligible, g)
		}
	}
	for _, want := range rules {
		if want.Effect != EffectAllow {
			continue
		}
		ops := expandOps(metas, want.Ops)
		for _, op := range ops {
			if !opCovered(eligible, op, metas[op], want, via) {
				return errGrant("cannot grant " + op + ": the caller does not hold it for the requested scope or duration")
			}
		}
	}
	return nil
}

func opCovered(held []Grant, op string, meta OpMeta, want Rule, via string) bool {
	wantWhen := want.When
	wantConj := flattenConj(wantWhen)
	wantFields := want.FieldSet()

	// 1. Refuse if any matching deny is not provably disjoint from want
	//    (or contains a legacy disallowed context.node operator — fail closed).
	for _, ru := range rulesOfEffect(held, op, meta, EffectDeny) {
		if ruleHasDisallowedNodeOp(ru) || !condsDisjoint(flattenConj(ru.When), wantConj, via) {
			return false
		}
	}

	allows := rulesOfEffect(held, op, meta, EffectAllow)
	if len(allows) == 0 {
		return false
	}

	wantProfile := buildProfile(wantConj)

	// 2. Fast path: a single allow rule subsumes want entirely.
	for _, ru := range allows {
		if ruleHasDisallowedNodeOp(ru) {
			continue
		}
		if !ru.FieldSet().Covers(wantFields) {
			continue
		}
		heldProfile := buildProfile(flattenConj(ru.When))
		if !heldProfile.allowsVia(via) {
			continue
		}
		if heldProfile.covers(wantProfile, "") {
			return true
		}
	}

	// 3. Single-axis union coverage for finite string `in` sets.
	for ref, wd := range wantProfile.str {
		if len(wd.values) <= 1 || wd.open {
			continue
		}
		covered := map[string]bool{}
		for _, ru := range allows {
			if ruleHasDisallowedNodeOp(ru) {
				continue
			}
			if !ru.FieldSet().Covers(wantFields) {
				continue
			}
			hp := buildProfile(flattenConj(ru.When))
			if !hp.allowsVia(via) || !hp.covers(wantProfile, ref) {
				continue
			}
			hd, ok := hp.str[ref]
			if !ok || hd.open {
				return true
			}
			for _, v := range hd.values {
				covered[v] = true
			}
		}
		allCovered := true
		for _, v := range wd.values {
			if !covered[v] {
				allCovered = false
				break
			}
		}
		if allCovered {
			return true
		}
	}
	return false
}

func rulesOfEffect(held []Grant, op string, meta OpMeta, effect string) []Rule {
	var out []Rule
	for _, g := range held {
		for _, ru := range g.Rules {
			if ru.Effect == effect && ruleMatchesOp(ru, op, meta) {
				out = append(out, ru)
			}
		}
	}
	return out
}

func ruleMatchesOp(ru Rule, op string, meta OpMeta) bool {
	if meta.ExplicitOnly {
		return ru.Lists(op)
	}
	return ru.CoversOp(op)
}

// strDomain represents a conjunctive constraint over a string reference.
type strDomain struct {
	open     bool     // true if unconstrained (only prefix constraints or absent)
	values   []string // exact finite allowed values when !open
	prefixes []string
	notVals  []string
}

func (d strDomain) covers(want strDomain) bool {
	for _, p := range d.prefixes {
		if want.open {
			if !slices.Contains(want.prefixes, p) && !slices.ContainsFunc(want.prefixes, func(wp string) bool { return strings.HasPrefix(wp, p) }) {
				return false
			}
		} else {
			for _, wv := range want.values {
				if !strings.HasPrefix(wv, p) {
					return false
				}
			}
		}
	}
	for _, nv := range d.notVals {
		if want.open {
			if !slices.Contains(want.notVals, nv) {
				return false
			}
		} else if slices.Contains(want.values, nv) {
			return false
		}
	}
	if !d.open {
		if want.open {
			return false
		}
		for _, wv := range want.values {
			if !slices.Contains(d.values, wv) {
				return false
			}
		}
	}
	return true
}

func (d strDomain) disjoint(other strDomain) bool {
	if !d.open && !other.open {
		for _, v := range d.values {
			if slices.Contains(other.values, v) {
				return false
			}
		}
		return true
	}
	if !d.open && other.open {
		if len(d.values) == 0 {
			return true
		}
		allExcluded := true
		for _, v := range d.values {
			blocked := slices.Contains(other.notVals, v)
			for _, p := range other.prefixes {
				if !strings.HasPrefix(v, p) {
					blocked = true
				}
			}
			if !blocked {
				allExcluded = false
				break
			}
		}
		return allExcluded
	}
	if d.open && !other.open {
		return other.disjoint(d)
	}
	return false
}

// intDomain represents an inclusive integer interval constraint.
type intDomain struct {
	hasMin bool
	min    int64
	hasMax bool
	max    int64
}

func (d intDomain) covers(want intDomain) bool {
	if d.hasMin {
		if !want.hasMin || want.min < d.min {
			return false
		}
	}
	if d.hasMax {
		if !want.hasMax || want.max > d.max {
			return false
		}
	}
	return true
}

func (d intDomain) disjoint(other intDomain) bool {
	if d.hasMax && other.hasMin && d.max < other.min {
		return true
	}
	if other.hasMax && d.hasMin && other.max < d.min {
		return true
	}
	return false
}

type condProfile struct {
	str   map[string]strDomain
	ints  map[string]intDomain
	atoms map[string]bool
	negs  map[string]bool
}

func buildProfile(conj []Cond) condProfile {
	p := condProfile{
		str:   map[string]strDomain{},
		ints:  map[string]intDomain{},
		atoms: map[string]bool{},
		negs:  map[string]bool{},
	}
	for _, c := range conj {
		if c.Not != nil {
			p.negs[singleCondKey(*c.Not)] = true
		}
		k := singleCondKey(c)
		p.atoms[k] = true

		switch {
		case c.Eq != nil && c.Eq.Left.isRef() && c.Eq.Right.Str != nil:
			ref, val := c.Eq.Left.Ref, *c.Eq.Right.Str
			d := p.str[ref]
			if d.values == nil && !d.open {
				d.values = []string{val}
			} else if !d.open {
				d.values = intersect(d.values, []string{val})
			} else {
				d.open = false
				d.values = []string{val}
			}
			p.str[ref] = d
		case c.Ne != nil && c.Ne.Left.isRef() && c.Ne.Right.Str != nil:
			ref, val := c.Ne.Left.Ref, *c.Ne.Right.Str
			d, ok := p.str[ref]
			if !ok {
				d.open = true
			}
			d.notVals = set(append(d.notVals, val))
			p.str[ref] = d
		case c.Prefix != nil && c.Prefix.Left.isRef() && c.Prefix.Right.Str != nil:
			ref, val := c.Prefix.Left.Ref, *c.Prefix.Right.Str
			d, ok := p.str[ref]
			if !ok {
				d.open = true
			}
			d.prefixes = set(append(d.prefixes, val))
			p.str[ref] = d
		case c.In != nil && c.In.Left.isRef():
			ref := c.In.Left.Ref
			d, ok := p.str[ref]
			if !ok || d.open {
				d.open = false
				d.values = set(c.In.Right)
			} else {
				d.values = intersect(d.values, set(c.In.Right))
			}
			p.str[ref] = d
		case c.Eq != nil && c.Eq.Left.isRef() && c.Eq.Right.Int != nil:
			ref, n := c.Eq.Left.Ref, *c.Eq.Right.Int
			d := p.ints[ref]
			d.min, d.hasMin = maxBound(d.hasMin, d.min, n), true
			d.max, d.hasMax = minBound(d.hasMax, d.max, n), true
			p.ints[ref] = d
		case c.Ge != nil && c.Ge.Left.isRef() && c.Ge.Right.Int != nil:
			ref, n := c.Ge.Left.Ref, *c.Ge.Right.Int
			d := p.ints[ref]
			d.min, d.hasMin = maxBound(d.hasMin, d.min, n), true
			p.ints[ref] = d
		case c.Gt != nil && c.Gt.Left.isRef() && c.Gt.Right.Int != nil:
			ref, n := c.Gt.Left.Ref, *c.Gt.Right.Int
			d := p.ints[ref]
			d.min, d.hasMin = maxBound(d.hasMin, d.min, n+1), true
			p.ints[ref] = d
		case c.Le != nil && c.Le.Left.isRef() && c.Le.Right.Int != nil:
			ref, n := c.Le.Left.Ref, *c.Le.Right.Int
			d := p.ints[ref]
			d.max, d.hasMax = minBound(d.hasMax, d.max, n), true
			p.ints[ref] = d
		case c.Lt != nil && c.Lt.Left.isRef() && c.Lt.Right.Int != nil:
			ref, n := c.Lt.Left.Ref, *c.Lt.Right.Int
			d := p.ints[ref]
			d.max, d.hasMax = minBound(d.hasMax, d.max, n-1), true
			p.ints[ref] = d
		}
	}
	return p
}

// allowsVia reports whether a held rule's context.via constraint (if any)
// permits the caller's current channel via.
func (p condProfile) allowsVia(via string) bool {
	if via == "" {
		return true
	}
	d, ok := p.str["context.via"]
	if !ok {
		return true
	}
	if !d.open && !slices.Contains(d.values, via) {
		return false
	}
	if slices.Contains(d.notVals, via) {
		return false
	}
	for _, pfx := range d.prefixes {
		if !strings.HasPrefix(via, pfx) {
			return false
		}
	}
	return true
}

// covers reports whether held profile p implies want profile, optionally
// skipping one finite string ref (for single-axis union checking).
func (p condProfile) covers(want condProfile, skipRef string) bool {
	for ref, hd := range p.str {
		if ref == skipRef {
			continue
		}
		wd, ok := want.str[ref]
		if !ok {
			return false
		}
		if !hd.covers(wd) {
			return false
		}
	}
	for ref, hd := range p.ints {
		wd, ok := want.ints[ref]
		if !ok {
			return false
		}
		if !hd.covers(wd) {
			return false
		}
	}
	// Every non-domain atom in held must also hold in want.
	for k := range p.atoms {
		if isDomainAtom(k, p) {
			continue
		}
		if !want.atoms[k] {
			return false
		}
	}
	return true
}

func isDomainAtom(k string, p condProfile) bool {
	// Atoms represented structurally by str/ints domains are already checked above.
	for ref, d := range p.str {
		if !d.open && len(d.values) == 1 && k == singleCondKey(EqStr(ref, d.values[0])) {
			return true
		}
		if !d.open && len(d.values) > 0 && k == singleCondKey(InStr(ref, d.values...)) {
			return true
		}
		for _, pfx := range d.prefixes {
			if k == singleCondKey(PrefixStr(ref, pfx)) {
				return true
			}
		}
		for _, nv := range d.notVals {
			if k == singleCondKey(NeStr(ref, nv)) {
				return true
			}
		}
	}
	for ref, d := range p.ints {
		if d.hasMin && d.hasMax && d.min == d.max && k == singleCondKey(Cond{Eq: &Cmp{Left: RefExpr(ref), Right: IntExpr(d.min)}}) {
			return true
		}
		if d.hasMin && (k == singleCondKey(GeInt(ref, d.min)) || k == singleCondKey(GtInt(ref, d.min-1))) {
			return true
		}
		if d.hasMax && (k == singleCondKey(LeInt(ref, d.max)) || k == singleCondKey(LtInt(ref, d.max+1))) {
			return true
		}
	}
	return false
}

func condsDisjoint(denyConj, wantConj []Cond, _ string) bool {
	if len(denyConj) == 0 {
		return false
	}
	dp := buildProfile(denyConj)
	wp := buildProfile(wantConj)
	for ref, dd := range dp.str {
		if wd, ok := wp.str[ref]; ok && dd.disjoint(wd) {
			return true
		}
	}
	for ref, dd := range dp.ints {
		if wd, ok := wp.ints[ref]; ok && dd.disjoint(wd) {
			return true
		}
	}
	for k := range dp.negs {
		if wp.atoms[k] {
			return true
		}
	}
	for k := range wp.negs {
		if dp.atoms[k] {
			return true
		}
	}
	return false
}

func intersect(a, b []string) []string {
	var out []string
	for _, v := range a {
		if slices.Contains(b, v) {
			out = append(out, v)
		}
	}
	return out
}

func maxBound(has bool, cur, next int64) int64 {
	if !has || next > cur {
		return next
	}
	return cur
}

func minBound(has bool, cur, next int64) int64 {
	if !has || next < cur {
		return next
	}
	return cur
}

type grantError string

func (e grantError) Error() string { return string(e) }
func errGrant(s string) error      { return grantError(s) }

func singleCondKey(c Cond) string {
	return key(Rule{When: []Cond{canonCond(c)}})
}

func expandOps(metas map[string]OpMeta, ops []string) []string {
	var out []string
	for _, op := range ops {
		if prefix, ok := strings.CutSuffix(op, "*"); ok {
			for name, meta := range metas {
				if strings.HasPrefix(name, prefix) && meta.Delegable() && !meta.ExplicitOnly {
					out = append(out, name)
				}
			}
			continue
		}
		out = append(out, op)
	}
	slices.Sort(out)
	return slices.Compact(out)
}
