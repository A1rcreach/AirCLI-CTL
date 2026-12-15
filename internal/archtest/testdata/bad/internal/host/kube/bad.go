package kube

import "github.com/A1rcreach/AirCLI-CTL/internal/primitive/execx"

// get reads a workload by running kubectl.
var get = execx.Run
