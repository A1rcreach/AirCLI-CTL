package service

import "github.com/A1rcreach/AirCLI-CTL/internal/spi"

// Module reaches systemd directly instead of through spi.Backend.
type Module struct {
	Units spi.Units
}
