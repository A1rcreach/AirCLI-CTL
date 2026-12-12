// Package identity is the pure part of the own account store: TOTP
// second factors (RFC 6238) and the login lockout rule. No I/O; time is
// passed in.
package identity

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// TOTP parameters (RFC 6238 defaults every authenticator app supports):
// HMAC-SHA1, 30-second steps, 6 digits; one step of clock skew either way.
const (
	TOTPStep   = 30
	TOTPDigits = 6
	TOTPSkew   = 1
	// SecretBytes is the length of a TOTP secret (160 bits, RFC 4226 §4).
	SecretBytes = 20
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// EncodeSecret is the base32 form authenticator apps take.
func EncodeSecret(secret []byte) string { return b32.EncodeToString(secret) }

// DecodeSecret parses the base32 form.
func DecodeSecret(s string) ([]byte, error) { return b32.DecodeString(strings.ToUpper(s)) }

// Code is the RFC 6238 code of secret at counter step.
func Code(secret []byte, step uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], step)
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1_000_000)
}

// Step is the time step of t.
func Step(t time.Time) uint64 { return uint64(t.Unix()) / TOTPStep }

// Verify checks code against the steps around now and returns the
// matched step. A step at or before last (the last accepted step) is
// refused: a code works once.
func Verify(secret []byte, code string, now time.Time, last uint64) (uint64, bool) {
	if len(code) != TOTPDigits {
		return 0, false
	}
	cur := Step(now)
	for d := -TOTPSkew; d <= TOTPSkew; d++ {
		s := uint64(int64(cur) + int64(d))
		if s <= last {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(Code(secret, s)), []byte(code)) == 1 {
			return s, true
		}
	}
	return 0, false
}

// URI is the otpauth:// URI (Key Uri Format) an authenticator app scans.
func URI(issuer, account string, secret []byte) string {
	v := url.Values{"secret": {EncodeSecret(secret)}, "issuer": {issuer}, "algorithm": {"SHA1"},
		"digits": {fmt.Sprint(TOTPDigits)}, "period": {fmt.Sprint(TOTPStep)}}
	return "otpauth://totp/" + url.PathEscape(issuer+":"+account) + "?" + v.Encode()
}

// Lockout is the lockout rule: MaxFailures consecutive failed logins
// lock the account for LockFor; a successful login, or an administrator
// setting a new password, clears the count. Its values are the settings
// identity.login.max_failures and identity.login.lock_seconds.
type Lockout struct {
	MaxFailures int
	LockFor     time.Duration
}

// Attempts is an account's failed-login state.
type Attempts struct {
	Failures    int
	LockedUntil int64 // unix seconds; 0 = not locked
}

// Locked reports whether the account is locked at now.
func (a Attempts) Locked(now time.Time) bool { return a.LockedUntil > now.Unix() }

// Fail records a failed login at now under rule l; the MaxFailures-th
// failure locks.
func (a Attempts) Fail(now time.Time, l Lockout) Attempts {
	a.Failures++
	if a.Failures >= l.MaxFailures {
		a.LockedUntil = now.Add(l.LockFor).Unix()
		a.Failures = 0
	}
	return a
}
