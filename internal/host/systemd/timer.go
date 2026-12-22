package systemd

import (
	"fmt"
	"path"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// TimerSpec defines a controlled scheduled job backed by a sandboxed systemd
// oneshot service and timer pair.
type TimerSpec struct {
	Name       string `json:"name"`
	OnCalendar string `json:"on_calendar"`
	ExecStart  string `json:"exec_start"`
	User       string `json:"user"`
	Persistent bool   `json:"persistent"`
}

// ValidateTimer checks naming, schedule, and command safety bounds.
func ValidateTimer(s TimerSpec) error {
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

// RenderTimerUnits returns the sandboxed .service and .timer unit contents for s.
func RenderTimerUnits(s TimerSpec) (serviceUnit, timerUnit string, err error) {
	if err := ValidateTimer(s); err != nil {
		return "", "", err
	}
	var svc strings.Builder
	fmt.Fprintf(&svc, "[Unit]\nDescription=AirCreach scheduled task %s\n\n[Service]\nType=oneshot\n", s.Name)
	if s.User != "" {
		fmt.Fprintf(&svc, "User=%s\n", s.User)
	}
	fmt.Fprintf(&svc, "ExecStart=%s\n", strings.TrimSpace(s.ExecStart))
	svc.WriteString("NoNewPrivileges=yes\n")
	svc.WriteString("ProtectSystem=strict\n")
	svc.WriteString("ProtectHome=yes\n")
	svc.WriteString("PrivateTmp=yes\n")
	svc.WriteString("CapabilityBoundingSet=\n")
	svc.WriteString("RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n")

	var tmr strings.Builder
	fmt.Fprintf(&tmr, "[Unit]\nDescription=AirCreach timer %s\n\n[Timer]\nOnCalendar=%s\n", s.Name, strings.TrimSpace(s.OnCalendar))
	if s.Persistent {
		tmr.WriteString("Persistent=true\n")
	}
	fmt.Fprintf(&tmr, "Unit=airctl-timer-%s.service\n\n[Install]\nWantedBy=timers.target\n", s.Name)
	return svc.String(), tmr.String(), nil
}
