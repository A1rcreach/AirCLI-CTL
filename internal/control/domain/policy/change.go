package policy

import "strings"

// Change is what replacing one set of rules with another does to the
// permissions: the operations, each under its effect, condition and fields,
// that appear and disappear.
func Change(have, want []Rule) (added, removed []Rule) {
	h, w := pairs(have), pairs(want)
	return regroup(w, h), regroup(h, w)
}

// pairs flattens rules to "op\x00constraint" keys.
func pairs(rules []Rule) map[string]Rule {
	out := map[string]Rule{}
	for _, r := range Canonical(rules) {
		constraint := key(Rule{Effect: r.Effect, When: r.When, Fields: r.Fields})
		for _, op := range r.Ops {
			out[op+"\x00"+constraint] = Rule{Effect: r.Effect, Ops: []string{op}, When: r.When, Fields: r.Fields}
		}
	}
	return out
}

// regroup is the grants of a missing from b, one rule per constraint.
func regroup(a, b map[string]Rule) []Rule {
	by := map[string]*Rule{}
	for k, g := range a {
		if _, ok := b[k]; ok {
			continue
		}
		constraint := k[strings.IndexByte(k, 0)+1:]
		if r, ok := by[constraint]; ok {
			r.Ops = append(r.Ops, g.Ops[0])
		} else {
			by[constraint] = &Rule{Effect: g.Effect, Ops: []string{g.Ops[0]}, When: g.When, Fields: g.Fields}
		}
	}
	out := []Rule{}
	for _, r := range by {
		out = append(out, *r)
	}
	return Canonical(out)
}
