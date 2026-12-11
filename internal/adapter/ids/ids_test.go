package ids

import (
	"regexp"
	"testing"
	"time"
)

type fixed time.Time

func (f fixed) Now() time.Time { return time.Time(f) }

func TestFormats(t *testing.T) {
	r := Random{Clock: fixed(time.Date(2026, 12, 11, 19, 42, 0, 0, time.UTC))}
	a, b := r.New(), r.New()
	if !regexp.MustCompile(`^20261211T194200-[0-9a-f]{16}$`).MatchString(a) || a == b {
		t.Fatalf("New: %q %q", a, b)
	}
	if tok := r.Token(); !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(tok) || tok == r.Token() {
		t.Fatalf("Token: %q", tok)
	}
}
