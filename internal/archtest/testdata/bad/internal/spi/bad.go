package spi

import "github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"

// ServiceSpec names a business thing in the SPI and borrows a domain type.
type ServiceSpec struct {
	Unit machine.Service
}
