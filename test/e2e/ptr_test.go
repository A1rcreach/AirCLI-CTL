package e2e_test

// ptrOf returns a pointer to v for optional request fields.
func ptrOf[T any](v T) *T { return &v }
