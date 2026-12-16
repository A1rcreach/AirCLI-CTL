package notify

import (
	"strings"
	"testing"
)

func TestSafeErrorMasksSecrets(t *testing.T) {
	got := SafeError("deliver token=abcdef failed")
	if strings.Contains(got, "abcdef") {
		t.Fatalf("%q", got)
	}
}
