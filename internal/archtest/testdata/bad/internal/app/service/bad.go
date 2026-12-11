package service

import "github.com/A1rcreach/AirCLI-CTL/internal/port"

// Module reaches systemd directly instead of through port.Backend.
type Module struct {
	Units port.Units
}
