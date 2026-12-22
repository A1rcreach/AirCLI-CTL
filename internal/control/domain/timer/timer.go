// Package timer defines the allowlist-based systemd-timer governance domain
// with strict command and schedule validation.
package timer

import (
	"path"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Spec defines a controlled scheduled job backed by a systemd timer + oneshot service.
type Spec struct {
	Name       string `json:"name"`
	OnCalendar string `json:"on_calendar"`
	ExecStart  string `json:"exec_start"`
	User       string `json:"user"`
	Persistent bool   `json:"persistent"`
}

// Validate enforces naming, schedule, and command safety bounds on Spec.
func Validate(s Spec) error {
	if err := validate.ServiceName(s.Name); err != nil {
		return err
	}
	if strings.TrimSpace(s.OnCalendar) == "" || strings.ContainsAny(s.OnCalendar, "\r\n;|`$") {
		return fault.User(fault.Invalid, "err.detail.service.invalid_on_calendar_schedule", nil, "invalid on_calendar schedule")
	}
	exec := strings.TrimSpace(s.ExecStart)
	if !strings.HasPrefix(exec, "/") || strings.ContainsAny(exec, "\r\n;|&$`><") {
		return fault.User(fault.SafetyCheck, "err.detail.service.timer_exec_start_safe_absolute_command", nil, "timer exec_start must be a safe absolute command without shell metacharacters")
	}
	bin, _, _ := strings.Cut(exec, " ")
	if strings.Contains(path.Clean(bin), ".airctl") || strings.Contains(exec, ".airctl") {
		return fault.User(fault.SafetyCheck, "err.detail.service.timer_exec_start_cannot_reference_airctl", nil, "timer exec_start cannot reference .airctl")
	}
	if s.User != "" {
		if err := validate.UserName(s.User, "timer user"); err != nil {
			return err
		}
	}
	return nil
}
