package reconcile

import "github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"

// Borrow makes the renewal's principal outside control/app/cert.
func Borrow() module.Caller {
	return module.InternalCaller(module.RenewPrincipal)
}
