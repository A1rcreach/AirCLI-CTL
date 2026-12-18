package port

import "context"

// DNS01Provider provisions and cleans up _acme-challenge TXT records for
// wildcard/DNS-01 ACME certificate issuance.
type DNS01Provider interface {
	Present(ctx context.Context, domain, keyAuth string) error
	CleanUp(ctx context.Context, domain, keyAuth string) error
}
