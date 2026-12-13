package hostfake

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/spi/spitest"
)

func TestContract(t *testing.T) {
	t.Run("Files", func(t *testing.T) {
		spitest.Files(t, NewFiles("/srv/c"), "/srv/c", spitest.Owner{})
	})
	t.Run("UnitFiles", func(t *testing.T) {
		fs := NewFiles("/etc/systemd/system")
		spitest.UnitFiles(t, NewUnitFiles(fs, "/etc/systemd/system"), spitest.FilesDisk(fs, spitest.Owner{}))
	})
	t.Run("TreeScanner", func(t *testing.T) {
		fs := NewFiles("/srv/c")
		spitest.TreeScanner(t, NewTree(fs), spitest.FilesDisk(fs, spitest.Owner{}), "/srv/c")
	})
}
