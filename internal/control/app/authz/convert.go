package authz

import (
	"slices"

	kitauthz "github.com/A1rcreach/air-kit/go/authz"
	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/spi"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dpol "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
)

func toKitMeta(op string, m api.OpMeta) (schema.ActionMeta, bool) {
	mode, ok := schema.ParseAuthMode(m.Mode)
	if !ok {
		return schema.ActionMeta{}, false
	}
	meta := schema.ActionMeta{
		Name:         op,
		Mode:         mode,
		ExplicitOnly: m.ExplicitOnly,
	}
	if m.OwnerRelation {
		meta.AllowedRelations = []string{"owner"}
	}
	return meta, true
}

func toKitMetas(metas map[string]api.OpMeta) (map[string]schema.ActionMeta, bool) {
	if metas == nil {
		return nil, true
	}
	out := make(map[string]schema.ActionMeta, len(metas))
	for op, m := range metas {
		am, ok := toKitMeta(op, m)
		if !ok {
			return nil, false
		}
		out[op] = am
	}
	return out, true
}

func toKitResource(r module.Resource) kitauthz.Resource {
	out := kitauthz.Resource{
		Type:  r.Type,
		ID:    r.ID,
		Owner: r.Owner,
	}
	switch len(r.States) {
	case 0:
	case 1:
		out.State = kitauthz.State{Attrs: r.States[0]}
	default:
		out.States = make([]kitauthz.State, len(r.States))
		for i, a := range r.States {
			out.States[i] = kitauthz.State{Attrs: a}
		}
	}
	return out
}

func fromKitFieldSet(f schema.FieldSet) api.FieldSet {
	if f.IsAll() {
		return api.AllFields()
	}
	names := f.Names()
	if len(names) == 0 {
		return api.NoFields()
	}
	return api.FieldSet{List: names}
}

func toKitFieldSetFromPolicy(f dpol.FieldSet) schema.FieldSet {
	if f.All {
		return schema.AllFields()
	}
	if len(f.List) == 0 {
		return schema.NoFields()
	}
	return schema.SomeFields(f.List...)
}

func fromKitFieldSetToPolicy(f schema.FieldSet) dpol.FieldSet {
	if f.IsAll() {
		return dpol.AllFields()
	}
	names := f.Names()
	if len(names) == 0 {
		return dpol.NoFields()
	}
	return dpol.FieldSet{List: names}
}

func toKitExpr(e dpol.Expr) expr.Expr {
	out := expr.Expr{Ref: e.Ref}
	if e.Str != nil {
		v := *e.Str
		out.Str = &v
	}
	if e.Int != nil {
		v := *e.Int
		out.Int = &v
	}
	if e.Bool != nil {
		v := *e.Bool
		out.Bool = &v
	}
	return out
}

func fromKitExpr(e expr.Expr) dpol.Expr {
	out := dpol.Expr{Ref: e.Ref}
	if e.Str != nil {
		v := *e.Str
		out.Str = &v
	}
	if e.Int != nil {
		v := *e.Int
		out.Int = &v
	}
	if e.Bool != nil {
		v := *e.Bool
		out.Bool = &v
	}
	return out
}

func toKitCmp(c *dpol.Cmp) *expr.Cmp {
	if c == nil {
		return nil
	}
	return &expr.Cmp{Left: toKitExpr(c.Left), Right: toKitExpr(c.Right)}
}

func fromKitCmp(c *expr.Cmp) *dpol.Cmp {
	if c == nil {
		return nil
	}
	return &dpol.Cmp{Left: fromKitExpr(c.Left), Right: fromKitExpr(c.Right)}
}

func toKitInCmp(c *dpol.InCmp) *expr.InCmp {
	if c == nil {
		return nil
	}
	return &expr.InCmp{Left: toKitExpr(c.Left), Right: slices.Clone(c.Right)}
}

func fromKitInCmp(c *expr.InCmp) *dpol.InCmp {
	if c == nil {
		return nil
	}
	return &dpol.InCmp{Left: fromKitExpr(c.Left), Right: slices.Clone(c.Right)}
}

func toKitCond(c dpol.Cond) expr.Cond {
	out := expr.Cond{
		Exists:     c.Exists,
		Eq:         toKitCmp(c.Eq),
		Ne:         toKitCmp(c.Ne),
		Prefix:     toKitCmp(c.Prefix),
		In:         toKitInCmp(c.In),
		Lt:         toKitCmp(c.Lt),
		Gt:         toKitCmp(c.Gt),
		Le:         toKitCmp(c.Le),
		Ge:         toKitCmp(c.Ge),
		Contains:   toKitCmp(c.Contains),
		Intersects: toKitInCmp(c.Intersects),
	}
	for _, x := range c.All {
		out.All = append(out.All, toKitCond(x))
	}
	for _, x := range c.Any {
		out.Any = append(out.Any, toKitCond(x))
	}
	if c.Not != nil {
		n := toKitCond(*c.Not)
		out.Not = &n
	}
	return out
}

func fromKitCond(c expr.Cond) dpol.Cond {
	out := dpol.Cond{
		Exists:     c.Exists,
		Eq:         fromKitCmp(c.Eq),
		Ne:         fromKitCmp(c.Ne),
		Prefix:     fromKitCmp(c.Prefix),
		In:         fromKitInCmp(c.In),
		Lt:         fromKitCmp(c.Lt),
		Gt:         fromKitCmp(c.Gt),
		Le:         fromKitCmp(c.Le),
		Ge:         fromKitCmp(c.Ge),
		Contains:   fromKitCmp(c.Contains),
		Intersects: fromKitInCmp(c.Intersects),
	}
	for _, x := range c.All {
		out.All = append(out.All, fromKitCond(x))
	}
	for _, x := range c.Any {
		out.Any = append(out.Any, fromKitCond(x))
	}
	if c.Not != nil {
		n := fromKitCond(*c.Not)
		out.Not = &n
	}
	return out
}

func toKitRule(r dpol.Rule) spi.Rule {
	out := spi.Rule{
		Effect:  spi.Effect(r.Effect),
		Actions: slices.Clone(r.Actions),
		Fields:  toKitFieldSetFromPolicy(r.Fields),
	}
	for _, c := range r.When {
		out.When = append(out.When, toKitCond(c))
	}
	return out
}

func fromKitRule(r spi.Rule) dpol.Rule {
	out := dpol.Rule{
		Effect:  dpol.Effect(r.Effect),
		Actions: slices.Clone(r.Actions),
		Fields:  fromKitFieldSetToPolicy(r.Fields),
	}
	for _, c := range r.When {
		out.When = append(out.When, fromKitCond(c))
	}
	return out
}

func toKitRules(rs []dpol.Rule) []spi.Rule {
	if rs == nil {
		return nil
	}
	out := make([]spi.Rule, len(rs))
	for i, r := range rs {
		out[i] = toKitRule(r)
	}
	return out
}

func fromKitRules(rs []spi.Rule) []dpol.Rule {
	if rs == nil {
		return nil
	}
	out := make([]dpol.Rule, len(rs))
	for i, r := range rs {
		out[i] = fromKitRule(r)
	}
	return out
}

func toKitWindow(w dpol.Window) expr.Window {
	return expr.Window{NotBefore: w.NotBefore, NotAfter: w.NotAfter}
}
