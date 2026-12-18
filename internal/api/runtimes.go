package api

import "github.com/A1rcreach/AirCLI-CTL/internal/runtimes"

// Runtime kinds (RuntimeSpec.Kind, RuntimeRef.Kind, ExtDescriptor.Runtime,
// role selector runtimes): the names of internal/runtimes.
const (
	RuntimeSystemd = runtimes.Systemd
	RuntimeDocker  = runtimes.Docker
	RuntimeKube    = runtimes.Kube
)

// RuntimeDescriptor is what every plane and the console know of one
// runtime (whether a service there has an enabled state, may be plain,
// lives in a service root, gets an artifact).
type RuntimeDescriptor = runtimes.Descriptor

// Runtimes is the runtime table the contract exports (like Extensions):
// the console renders runtime choices and their rules from it.
var Runtimes = runtimes.All
