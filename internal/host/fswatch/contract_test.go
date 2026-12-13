package fswatch

import (
	"os"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/spi/spitest"
)

func TestContract(t *testing.T) {
	spitest.TreeScanner(t, Scanner{}, osDisk{}, t.TempDir())
}

// osDisk sets up and inspects the test's directory directly.
type osDisk struct{}

func (osDisk) Mkdir(abs string) error { return os.Mkdir(abs, 0o755) }
func (osDisk) Write(abs string, data []byte, mode uint32) error {
	if err := os.WriteFile(abs, data, os.FileMode(mode)); err != nil {
		return err
	}
	return os.Chmod(abs, os.FileMode(mode))
}
func (osDisk) Read(abs string) ([]byte, error) { return os.ReadFile(abs) }
func (osDisk) Exists(abs string) bool {
	_, err := os.Lstat(abs)
	return err == nil
}
