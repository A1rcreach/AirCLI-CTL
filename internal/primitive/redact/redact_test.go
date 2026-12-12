package redact

import (
	"strings"
	"testing"
)

func TestLine(t *testing.T) {
	if got := Line("connecting with token=abcdef1234 to x"); strings.Contains(got, "abcdef1234") || !Carries("--password hunter2") || Carries("plain text") {
		t.Fatalf("redact: %q", got)
	}
}
