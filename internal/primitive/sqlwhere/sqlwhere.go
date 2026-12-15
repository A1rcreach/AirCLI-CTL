// Package sqlwhere builds the WHERE clause of a query from optional
// conditions: a condition with an empty (zero) value is left out.
package sqlwhere

import "strings"

// Where is a conjunction of conditions and their arguments.
type Where struct {
	conds []string
	args  []any
}

// Eq adds col = v unless v is empty.
func (w *Where) Eq(col, v string) *Where {
	if v != "" {
		w.conds, w.args = append(w.conds, col+"=?"), append(w.args, v)
	}
	return w
}

// Prefix adds "col starts with p" unless p is empty (exact, no pattern
// characters).
func (w *Where) Prefix(col, p string) *Where {
	if p != "" {
		w.conds, w.args = append(w.conds, "substr("+col+",1,?)=?"), append(w.args, len(p), p)
	}
	return w
}

// Scoped adds "col is v or starts with v:" unless v is empty: a channel
// and every named channel under it ("web" matches "web" and "web:x").
func (w *Where) Scoped(col, v string) *Where {
	if v != "" {
		p := v + ":"
		w.conds, w.args = append(w.conds, "("+col+"=? OR substr("+col+",1,?)=?)"), append(w.args, v, len(p), p)
	}
	return w
}

// AnyEq adds (a = v OR b = v ...) unless v is empty.
func (w *Where) AnyEq(v string, cols ...string) *Where {
	if v == "" {
		return w
	}
	or := make([]string, len(cols))
	for i, c := range cols {
		or[i] = c + "=?"
		w.args = append(w.args, v)
	}
	w.conds = append(w.conds, "("+strings.Join(or, " OR ")+")")
	return w
}

// Cmp adds "col op n" unless n is zero (op is one of <, <=, >, >=).
func (w *Where) Cmp(col, op string, n int64) *Where {
	if n != 0 {
		w.conds, w.args = append(w.conds, col+op+"?"), append(w.args, n)
	}
	return w
}

// SQL is " WHERE ..." ("" without conditions) and its arguments.
func (w *Where) SQL() (string, []any) {
	if len(w.conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(w.conds, " AND "), w.args
}
