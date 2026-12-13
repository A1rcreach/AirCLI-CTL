package service

import "github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"

// Any makes whatever principal it is given.
func Any(p string) module.Caller {
	return module.InternalCaller(p)
}
