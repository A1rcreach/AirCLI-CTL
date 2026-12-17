package docker

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// A container's and a compose project's vital signs; a gone object has none.
func TestVitals(t *testing.T) {
	var b Backend
	c := spi.Observation{Present: true, Native: spi.Native{Docker: &spi.DockerNative{Status: "running", Health: "healthy", RestartCount: 2}}}
	if v := b.Vitals(c); v != (spi.Vitals{State: "running/healthy", Restarts: 2, Running: 1, Desired: 1}) {
		t.Fatalf("%+v", v)
	}
	p := spi.Observation{Present: true, Native: spi.Native{Compose: &spi.ComposeNative{Members: []spi.ComposeMember{
		{Status: "running", RestartCount: 1}, {Status: "exited", RestartCount: 3}}}}}
	if v := b.Vitals(p); v != (spi.Vitals{State: "1/2 running", Restarts: 4, Running: 1, Desired: 2}) {
		t.Fatalf("%+v", v)
	}
	if v := b.Vitals(spi.Observation{}); v != (spi.Vitals{}) {
		t.Fatalf("%+v", v)
	}
}
