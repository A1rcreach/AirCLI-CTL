package node

import (
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func faultInvalid(format string, args ...any) error {
	return fault.New(fault.Invalid, "%s", fmt.Sprintf(format, args...))
}
