package fsx

import (
	"errors"
	"io"

	"golang.org/x/sys/unix"
)

// ReadRange reads at most max bytes of name starting at offset.
func (d *Dir) ReadRange(name string, offset, max int64) ([]byte, unix.Stat_t, error) {
	var st unix.Stat_t
	if err := checkName(name); err != nil {
		return nil, st, err
	}
	if max <= 0 {
		return nil, st, unsafe(d.join(name), "invalid read range")
	}
	f, st, err := d.OpenFile(name)
	if err != nil {
		return nil, st, err
	}
	defer f.Close()
	if offset >= st.Size {
		return []byte{}, st, nil
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, st, err
	}
	remain := st.Size - offset
	if remain > max {
		remain = max
	}
	buf := make([]byte, remain)
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, st, err
	}
	return buf[:n], st, nil
}

// Append appends data to an existing regular file (O_APPEND, no follow).
func (d *Dir) Append(name string, data []byte) error {
	if err := checkName(name); err != nil {
		return err
	}
	fd, err := d.openat(name, unix.O_WRONLY|unix.O_APPEND|unix.O_NOFOLLOW|unix.O_NOCTTY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return unsafe(d.join(name), "not a regular file")
	}
	for len(data) > 0 {
		n, err := unix.Write(fd, data)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
