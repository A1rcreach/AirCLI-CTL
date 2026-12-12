package port

import "context"

type requestKey struct{}

// WithRequest tags ctx with the request a handler runs for: every
// ctl.db write transaction under it records, in the same transaction,
// that the request committed something (request_commits), so Settle
// can tell a local write that committed before the service stopped.
func WithRequest(ctx context.Context, requestID string) context.Context {
	return context.WithValue(ctx, requestKey{}, requestID)
}

// RequestOf is the request ctx is tagged with ("" = none).
func RequestOf(ctx context.Context) string {
	id, _ := ctx.Value(requestKey{}).(string)
	return id
}
