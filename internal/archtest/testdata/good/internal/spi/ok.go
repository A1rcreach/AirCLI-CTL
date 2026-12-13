package spi

import "github.com/A1rcreach/AirCLI-CTL/internal/fault"

// Units names machine things only.
type Units interface {
	Restart(unit string) error
}

// ErrGone is a fault kind.
var ErrGone = fault.NotFound
