package files

import (
	"os"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/spi/spitest"
)

func TestContract(t *testing.T) {
	dir := t.TempDir()
	spitest.Files(t, &Root{Allowed: []string{dir}}, dir, spitest.Owner{UID: os.Getuid(), GID: os.Getgid()})
}
