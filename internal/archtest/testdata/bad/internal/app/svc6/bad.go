package svc6

import "github.com/A1rcreach/AirCLI-CTL/internal/host/files"

// Module picks an SPI implementation itself instead of taking spi.Files.
type Module struct {
	Files *files.Root
}
