package docker

import "github.com/A1rcreach/AirCLI-CTL/internal/primitive/unixhttp"

// client talks to the engine's API over its socket.
var client unixhttp.Client
