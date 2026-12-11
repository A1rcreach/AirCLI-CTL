package wiring

import "testing"

// Build's self-check: every op has a definition, a policy class, and
// write ⇔ recoverer.
func TestTablesSelfCheck(t *testing.T) {
	if _, _, err := tables(); err == nil {
		t.Fatal("empty tables accepted")
	}
}
