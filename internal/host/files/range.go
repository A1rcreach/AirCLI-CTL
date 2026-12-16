package files

import (
	"os"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/fsx"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// ReadFileRange reads at most max bytes of abs starting at offset.
func (r *Root) ReadFileRange(abs string, offset, max int64) ([]byte, spi.FileInfo, error) {
	if err := r.check(abs); err != nil {
		return nil, spi.FileInfo{}, err
	}
	if max <= 0 {
		return nil, spi.FileInfo{}, &os.PathError{Op: "read", Path: abs, Err: os.ErrInvalid}
	}
	d, name, err := fsx.OpenParent(abs)
	if err != nil {
		return nil, spi.FileInfo{}, err
	}
	defer d.Close()
	b, st, err := d.ReadRange(name, offset, max)
	if err != nil {
		return nil, spi.FileInfo{}, err
	}
	return b, info(st), nil
}

// AppendFile appends data to an existing regular file.
func (r *Root) AppendFile(abs string, data []byte) error {
	if err := r.check(abs); err != nil {
		return err
	}
	d, name, err := fsx.OpenParent(abs)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Append(name, data)
}
