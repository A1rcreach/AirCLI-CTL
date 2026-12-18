package sso

import (
	"context"

	ds "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
)

// Setting keys owned by the SSO module.
const (
	// OIDCRotationGrace is how long a rotated-out SSO OIDC signing key
	// keeps verifying the tokens it signed (and stays in the JWK set).
	OIDCRotationGrace ds.Key = "sso.oidc.rotation_grace_seconds"
)

// SettingReader reads runtime SSO settings.
type SettingReader interface {
	Int(ctx context.Context, key ds.Key) (int64, error)
}

// Settings declares the SSO system items.
func (m *Module) Settings() ds.Set {
	return ds.Set{Owner: "sso", Items: []ds.Desc{
		// a grace shorter than a minute cuts off tokens still in flight;
		// one longer than a day keeps retired keys exposed for no use
		// (access tokens live a few minutes).
		{Key: OIDCRotationGrace, Scope: ds.System, Kind: ds.Int, Min: 60, Max: 86400, Step: 1, Default: "3600", Category: ds.Security, Order: 10, Security: true},
	}}
}

func (m *Module) graceSeconds(ctx context.Context) int64 {
	if m.Values != nil {
		if n, err := m.Values.Int(ctx, OIDCRotationGrace); err == nil && n >= 60 {
			return n
		}
	}
	return 3600
}
