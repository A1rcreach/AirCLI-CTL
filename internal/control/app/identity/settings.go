package identity

import ds "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"

// The identity module's system items.
const (
	// OIDCRotationGrace is how long a rotated-out OIDC signing key keeps
	// verifying the tokens it signed (and stays in the JWK set).
	OIDCRotationGrace ds.Key = "identity.oidc.rotation_grace_seconds"
	// LoginMaxFailures is how many failed logins in a row lock an account.
	LoginMaxFailures ds.Key = "identity.login.max_failures"
	// LoginLockSeconds is how long such a lock lasts.
	LoginLockSeconds ds.Key = "identity.login.lock_seconds"
)

// Settings declares the identity items: the account list's columns, the
// login lockout and the OIDC key grace.
func (m *Module) Settings() ds.Set {
	return ds.Set{Owner: "identity", Items: []ds.Desc{
		{Key: "identity.columns", Scope: ds.Account, Kind: ds.List, Values: []string{"name", "roles", "host", "totp", "disabled", "locked_until", "created_at"}, MaxItems: 7,
			Default: `["name","roles","host","totp","disabled","locked_until","created_at"]`, Category: ds.Lists, Order: 80},
		// fewer than 3 failures locks out a mistyping owner, more than 20
		// leaves guessing too cheap; a lock under a minute does not slow a
		// guesser, one over a day is a denial of service on the owner
		{Key: LoginMaxFailures, Scope: ds.System, Kind: ds.Int, Min: 3, Max: 20, Step: 1, Default: "5", Category: ds.Security, Order: 10, Security: true},
		{Key: LoginLockSeconds, Scope: ds.System, Kind: ds.Int, Min: 60, Max: 86400, Step: 1, Default: "900", Category: ds.Security, Order: 20, Security: true},
		// a grace shorter than a minute cuts off tokens still in flight,
		// one longer than a day keeps retired keys exposed for no use
		// (access tokens live 5 minutes)
		{Key: OIDCRotationGrace, Scope: ds.System, Kind: ds.Int, Min: 60, Max: 86400, Step: 1, Default: "600", Category: ds.Security, Order: 30, Security: true},
	}}
}
