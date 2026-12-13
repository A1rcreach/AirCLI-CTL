// Package setting is the registry of settings an administrator can change
// at run time (airctl system settings set): each has a key, a default and
// a range. Everything else the daemon is configured with lives in
// /etc/airctl/config.json and needs a restart. Pure: no I/O.
package setting

import "github.com/A1rcreach/AirCLI-CTL/internal/fault"

// Key names a setting.
type Key string

// The settings.
const (
	// OIDCRotationGrace is how long a rotated-out OIDC signing key keeps
	// verifying the tokens it signed (and stays in the JWK set).
	OIDCRotationGrace Key = "identity.oidc.rotation_grace_seconds"
	// LoginMaxFailures is how many failed logins in a row lock an account.
	LoginMaxFailures Key = "identity.login.max_failures"
	// LoginLockSeconds is how long such a lock lasts.
	LoginLockSeconds Key = "identity.login.lock_seconds"
	// ReconcileFallback is the period of the CTL service's fallback
	// reconcile pass; daemon events trigger passes in between.
	ReconcileFallback Key = "reconcile.fallback_seconds"
	// CertNoticeDays is how many days before a site certificate expires
	// the administrators are told (once per expiry date).
	CertNoticeDays Key = "cert.notice_days"
)

// Def is one setting: its default and the range a value must be in.
type Def struct {
	Key     Key
	Default int64
	Min     int64
	Max     int64
	Note    string
}

// defs lists the settings in display order. Ranges: a grace shorter than
// a minute would cut off tokens still in flight, one longer than a day
// keeps retired keys exposed for no use (access tokens live 5 minutes).
var defs = []Def{
	{OIDCRotationGrace, 600, 60, 86400, "seconds a rotated-out OIDC signing key keeps verifying its tokens"},
	// fewer than 3 failures locks out a mistyping owner, more than 20
	// leaves guessing too cheap; a lock under a minute does not slow a
	// guesser, one over a day is a denial of service on the owner
	{LoginMaxFailures, 5, 3, 20, "failed logins in a row that lock an account"},
	{LoginLockSeconds, 900, 60, 86400, "seconds an account stays locked after too many failed logins"},
	// events (unit state, owned drift, service changes) give immediacy; the
	// fallback only catches what no event announced: under a minute would
	// poll the daemon for nothing, over a day leaves silent drift too long
	{ReconcileFallback, 600, 60, 86400, "seconds between the CTL service's fallback reconcile passes"},
	// under a day leaves no time to act, over 90 days warns about every
	// certificate of the usual 90-day ACME lifetime all the time
	{CertNoticeDays, 21, 1, 90, "days before a site certificate expires that administrators are told"},
}

// All returns every setting.
func All() []Def { return append([]Def(nil), defs...) }

// Lookup finds a setting by key.
func Lookup(key string) (Def, bool) {
	for _, d := range defs {
		if string(d.Key) == key {
			return d, true
		}
	}
	return Def{}, false
}

// Of returns the definition of a key the code itself names (panics on a
// key that is not in the registry: a programming error).
func Of(k Key) Def {
	d, ok := Lookup(string(k))
	if !ok {
		panic("setting: unknown key " + string(k))
	}
	return d
}

// Check validates a value against the setting's range.
func (d Def) Check(v int64) error {
	if v < d.Min || v > d.Max {
		return fault.New(fault.Invalid, "%s: %d is out of range %d..%d", d.Key, v, d.Min, d.Max)
	}
	return nil
}
