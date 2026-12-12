package identity

import (
	"strings"
	"testing"
	"time"
)

// RFC 6238 appendix B test vectors (SHA1 seed "12345678901234567890"),
// last six digits.
func TestCodeRFC6238(t *testing.T) {
	secret := []byte("12345678901234567890")
	for _, c := range []struct {
		t    int64
		want string
	}{{59, "287082"}, {1111111109, "081804"}, {1111111111, "050471"}, {1234567890, "005924"}, {2000000000, "279037"}, {20000000000, "353130"}} {
		if got := Code(secret, Step(time.Unix(c.t, 0))); got != c.want {
			t.Errorf("t=%d: %s, want %s", c.t, got, c.want)
		}
	}
}

func TestVerifySkewAndReplay(t *testing.T) {
	secret := []byte("12345678901234567890")
	now := time.Unix(1111111111, 0)
	prev := Code(secret, Step(now)-1)
	s, ok := Verify(secret, prev, now, 0)
	if !ok || s != Step(now)-1 {
		t.Fatal("one step of skew refused")
	}
	if _, ok := Verify(secret, prev, now, s); ok {
		t.Fatal("a code was accepted twice")
	}
	if _, ok := Verify(secret, Code(secret, Step(now)-2), now, 0); ok {
		t.Fatal("two steps of skew accepted")
	}
	if _, ok := Verify(secret, "12345", now, 0); ok {
		t.Fatal("short code accepted")
	}
	got, _ := DecodeSecret(strings.ToLower(EncodeSecret(secret)))
	if string(got) != string(secret) {
		t.Fatal("base32 round trip")
	}
	if u := URI("airctl", "alice", secret); !strings.HasPrefix(u, "otpauth://totp/airctl:alice?") || !strings.Contains(u, "secret=") {
		t.Fatal(u)
	}
}

func TestLockout(t *testing.T) {
	now := time.Unix(1000, 0)
	l := Lockout{MaxFailures: 4, LockFor: 7 * time.Minute}
	var a Attempts
	for i := 1; i < l.MaxFailures; i++ {
		if a = a.Fail(now, l); a.Locked(now) {
			t.Fatalf("locked after %d failures", i)
		}
	}
	a = a.Fail(now, l)
	if !a.Locked(now) || !a.Locked(now.Add(l.LockFor-time.Second)) || a.Locked(now.Add(l.LockFor)) {
		t.Fatalf("lock %+v", a)
	}
}
