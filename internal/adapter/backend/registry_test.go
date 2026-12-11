package backend

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

type stub struct {
	port.Backend
	kind service.BackendKind
}

func (s stub) Kind() service.BackendKind { return s.kind }

func TestRegistry(t *testing.T) {
	a, b := stub{kind: "systemd"}, stub{kind: "nohup"}
	r := NewRegistry(a, b)
	if got, err := r.For("nohup"); err != nil || got != b {
		t.Fatalf("For(nohup) = %v, %v", got, err)
	}
	if _, err := r.For("launchd"); fault.KindOf(err) != fault.Invalid {
		t.Errorf("unknown kind: %v", err)
	}
}
