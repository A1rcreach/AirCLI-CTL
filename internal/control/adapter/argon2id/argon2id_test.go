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
