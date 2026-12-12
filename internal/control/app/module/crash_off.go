//go:build !crashtest

package module

// Crashpoint is the crash-test hook; without -tags crashtest it does
// nothing.
func Crashpoint(...string) {}
