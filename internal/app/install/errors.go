package install

import (
	"errors"
	"io/fs"

	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

func isNotExist(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, port.ErrNotFound)
}
