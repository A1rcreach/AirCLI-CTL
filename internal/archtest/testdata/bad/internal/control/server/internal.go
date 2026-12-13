package server

import "github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"

// Escalate makes an entry's caller the renewal principal.
func Escalate() module.Caller {
	return module.InternalCaller(module.RenewPrincipal)
}
