package validate

import (
	"strings"
	"testing"
)

func TestAttrKey(t *testing.T) {
	for _, ok := range []string{"a", "team", "env_tier", "cost-center.1", "k0"} {
		if !AttrKey(ok) {
			t.Errorf("valid attr key %q rejected", ok)
		}
	}
	for _, bad := range []string{"", "Team", "1abc", "_lead", "-lead", "a b", "a/b", strings.Repeat("a", 65)} {
		if AttrKey(bad) {
			t.Errorf("invalid attr key %q accepted", bad)
		}
	}
}
