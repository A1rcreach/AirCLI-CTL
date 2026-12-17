package svc8

import dl "github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"

// Home assumes the fresh install's root instead of reading the catalog.
func Home(l dl.Layout) string { return l.Home(dl.BuiltinRoot) }
