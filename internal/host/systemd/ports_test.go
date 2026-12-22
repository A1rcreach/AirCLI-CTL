package systemd

import (
	"slices"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

func TestObservedPorts(t *testing.T) {
	var b Backend
	ref := spi.Ref{Kind: spi.RuntimeSystemd, Systemd: &spi.SystemdRef{Unit: "web.service"}}
	o := spi.Observation{
		Present: true,
		Native: spi.Native{
			Systemd: &spi.SystemdNative{
				MainPID:     4200,
				SocketUnits: []string{"web.socket"},
				SocketPorts: []int{8080},
			},
		},
	}
	listeners := []spi.Listener{
		{Port: 8081, PID: 4201, Unit: "web.service"}, // unit match
		{Port: 8082, PID: 4200, Unit: "other.scope"}, // MainPID match
		{Port: 8083, PID: 4202, Unit: "web.socket"},  // TriggeredBy .socket unit match
		{Port: 8080, PID: 1, Unit: "init.scope"},     // socket activation on configured SocketPort
		{Port: 22, PID: 1, Unit: "init.scope"},       // unrelated init.scope port (must NOT match!)
		{Port: 9090, PID: 9999, Unit: "db.service"},  // unrelated service
		{Port: 8081, PID: 4203, Unit: "web.service"}, // duplicate port
	}
	got := b.ObservedPorts(ref, o, listeners)
	want := []int{8080, 8081, 8082, 8083}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	// Absent unit reports nothing.
	if got := b.ObservedPorts(ref, spi.Observation{Present: false}, listeners); len(got) != 0 {
		t.Fatalf("absent unit reported %v", got)
	}
}
