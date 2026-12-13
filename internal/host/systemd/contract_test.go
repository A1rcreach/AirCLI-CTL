//go:build harness

// Store writes root-owned files: the contract runs as root inside the harness.

package systemd

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi/spitest"
)

func TestContract(t *testing.T) {
	dir := t.TempDir()
	units, scratch := filepath.Join(dir, "units"), filepath.Join(dir, "scratch")
	for _, d := range []string{units, scratch} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	marker := []byte("# base unit of spitest\n")
	s := &Store{UnitDir: units, ScratchDir: scratch, IDs: ids.Random{Clock: clock.System{}},
		Base:   func(string) []byte { return append([]byte("[Unit]\n"), marker...) },
		IsBase: func(b []byte) bool { return bytes.Contains(b, marker) }}
	spitest.UnitFiles(t, s, osDisk{})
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
