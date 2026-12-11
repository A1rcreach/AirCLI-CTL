package x

import (
	_ "os/exec" // allowed in dev tools

	_ "github.com/A1rcreach/AirCLI-CTL/internal/adapter/sqlite" // tools see only archtest
)
