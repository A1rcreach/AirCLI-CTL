package service

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
)

// factAttrs maps service domain classification facts into the generic
// attribute map consumed by control/domain/policy. Keeping this mapping inside
// control/app/service prevents the policy algebra from coupling to services.
func factAttrs(f svc.Facts) map[string]string {
	plain := "false"
	if f.Plain {
		plain = "true"
	}
	return map[string]string{
		"kind":      policy.Service,
		"name":      f.Name,
		"home":      f.Home,
		"runtime":   f.Runtime,
		"plain":     plain,
		"origin":    f.Origin,
		"run_user":  f.RunUser,
		"run_group": f.RunGroup,
		"hardening": f.Hardening,
	}
}
