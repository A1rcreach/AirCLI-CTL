package authz

import (
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
)

// Delegable reports whether a role permission may name op: an exact
// delegable operation, or "prefix.*" covering at least one. classes is
// the operation table's class column.
func Delegable(classes map[string]access.Class, op string) bool {
	if prefix, ok := strings.CutSuffix(op, "*"); ok && strings.HasSuffix(prefix, ".") {
		for o, c := range classes {
			if strings.HasPrefix(o, prefix) && len(o) > len(prefix) && c.Delegable() {
				return true
			}
		}
		return false
	}
	c, ok := classes[op]
	return ok && c.Delegable()
}
