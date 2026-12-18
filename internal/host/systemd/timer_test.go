package systemd

import (
	"strings"
	"testing"
)

func TestRenderTimerUnits(t *testing.T) {
	svc, tmr, err := RenderTimerUnits(TimerSpec{
		Name:       "prune-logs",
		OnCalendar: "daily",
		ExecStart:  "/usr/local/bin/cleanup --days 7",
		User:       "ops",
		Persistent: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Type=oneshot",
		"NoNewPrivileges=yes",
		"ProtectSystem=strict",
		"ProtectHome=yes",
		"PrivateTmp=yes",
		"CapabilityBoundingSet=",
		"ExecStart=/usr/local/bin/cleanup --days 7",
	} {
		if !strings.Contains(svc, want) {
			t.Errorf("service unit missing %q:\n%s", want, svc)
		}
	}
	if !strings.Contains(tmr, "OnCalendar=daily") || !strings.Contains(tmr, "Persistent=true") {
		t.Errorf("unexpected timer unit:\n%s", tmr)
	}
	if _, _, err := RenderTimerUnits(TimerSpec{Name: "bad", OnCalendar: "daily", ExecStart: "/usr/bin/echo hi; id"}); err == nil {
		t.Error("expected shell injection exec_start rejection")
	}
}
