package argon2id

import (
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

func TestHashVerify(t *testing.T) {
	h := Hasher{Memory: 8 << 10, Time: 1, Threads: 1, IDs: &hostfake.IDs{}}
	s, err := h.Hash("correct horse")
	if err != nil || !strings.HasPrefix(s, "$argon2id$v=19$m=8192,t=1,p=1$") {
		t.Fatalf("%s %v", s, err)
	}
	if !h.Verify(s, "correct horse") || h.Verify(s, "wrong") || h.Verify("$6$x$y", "correct horse") {
		t.Fatal("verify")
	}
	if s2, _ := h.Hash("correct horse"); s2 == s {
		t.Fatal("salt reused")
	}
}

func TestVerifyRejectsOutOfRangeParams(t *testing.T) {
	h := Hasher{Memory: 8 << 10, Time: 1, Threads: 1, IDs: &hostfake.IDs{}}
	valid, err := h.Hash("pw")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(valid, "$")
	badParams := []string{
		"m=8192,t=1,p=0",
		"m=8192,t=1,p=9",
		"m=0,t=1,p=1",
		"m=8192,t=0,p=1",
		"m=2097152,t=1,p=1",
		"m=8192,t=17,p=1",
	}
	for _, bp := range badParams {
		forged := strings.Join([]string{parts[0], parts[1], parts[2], bp, parts[4], parts[5]}, "$")
		if h.Verify(forged, "pw") {
			t.Fatalf("Verify accepted out-of-range params %q", bp)
		}
	}
}
