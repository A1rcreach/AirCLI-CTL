//go:build harness

package acceptance

// ptrOf returns a pointer to v for optional request fields.
func ptrOf[T any](v T) *T { return &v }
