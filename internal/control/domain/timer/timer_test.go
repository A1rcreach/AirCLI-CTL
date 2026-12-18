package timer

import (
	"errors"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func TestTimerValidation(t *testing.T) {
	ok := Spec{Name: "db-vacuum", OnCalendar: "daily", ExecStart: "/usr/local/bin/vacuum-db", User: "ops"}
	if err := Validate(ok); err != nil {
		t.Fatalf("valid timer rejected: %v", err)
	}
	for _, bad := range []Spec{
		{Name: "bad1", OnCalendar: "daily", ExecStart: "relative/bin"},
		{Name: "bad2", OnCalendar: "daily", ExecStart: "/bin/echo ok; rm -rf /"},
		{Name: "bad3", OnCalendar: "daily", ExecStart: "/bin/cat /srv/ac/.airctl/secrets/master"},
	} {
		if err := Validate(bad); !errors.Is(err, fault.SafetyCheck) {
			t.Errorf("%s: got %v, want SafetyCheck", bad.Name, err)
		}
	}
}
