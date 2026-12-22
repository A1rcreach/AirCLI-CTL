package policy

import "strings"

// Change is what replacing one set of rules with another does to the
// permissions: the operations, each under its selector, that appear and
// disappear (an operation under a narrower or wider selector counts as
// one removed and one added: selectors match exactly).
func Change(have, want []Rule) (added, removed []Rule) {
	h, w := pairs(have), pairs(want)
	return regroup(w, h), regroup(h, w)
}

// pairs flattens rules to "op\x00selector" keys.
func pairs(rules []Rule) map[string]Rule {
	out := map[string]Rule{}
	for _, r := range Canonical(rules) {
		sel := key(Rule{Effect: r.Effect, Selector: r.Selector})
		for _, op := range r.Ops {
			out[op+"\x00"+sel] = Rule{Effect: r.Effect, Ops: []string{op}, Selector: r.Selector}
		}
	}
	return out
}

// regroup is the grants of a missing from b, one rule per selector.
func regroup(a, b map[string]Rule) []Rule {
	by := map[string]*Rule{}
	for k, g := range a {
		if _, ok := b[k]; ok {
			continue
		}
		sel := k[strings.IndexByte(k, 0)+1:]
		if r, ok := by[sel]; ok {
			r.Ops = append(r.Ops, g.Ops[0])
		} else {
			by[sel] = &Rule{Effect: g.Effect, Ops: []string{g.Ops[0]}, Selector: g.Selector}
		}
	}
	out := []Rule{}
	for _, r := range by {
		out = append(out, *r)
	}
	return Canonical(out)
}
