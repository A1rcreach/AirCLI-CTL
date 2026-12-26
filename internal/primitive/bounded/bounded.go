// Package bounded enforces hard upper bounds on io.Reader streams without
// silent truncation. Every helper reads up to max+1 bytes so an oversized
// stream always surfaces ErrLimitExceeded rather than a clean EOF.
package bounded

import (
	"errors"
	"io"
	"math"
)

// ErrLimitExceeded is returned when an input stream exceeds its configured byte limit.
var ErrLimitExceeded = errors.New("bounded: limit exceeded")

// ReadAll reads all bytes from r up to max. If r yields more than max bytes,
// ReadAll returns nil and ErrLimitExceeded.
func ReadAll(r io.Reader, max int64) ([]byte, error) {
	if max < 0 {
		return nil, ErrLimitExceeded
	}
	limit := max + 1
	if max == math.MaxInt64 {
		limit = math.MaxInt64
	}
	b, err := io.ReadAll(io.LimitReader(r, limit))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, ErrLimitExceeded
	}
	return b, nil
}

// Copy copies at most max bytes from src to dst. If src contains more than max
// bytes, dst receives at most max bytes and Copy returns ErrLimitExceeded.
func Copy(dst io.Writer, src io.Reader, max int64) (int64, error) {
	if max < 0 {
		return 0, ErrLimitExceeded
	}
	n, err := io.Copy(dst, io.LimitReader(src, max))
	if err != nil {
		return n, err
	}
	if n < max {
		return n, nil
	}
	var probe [1]byte
	for {
		pn, perr := src.Read(probe[:])
		if pn > 0 {
			return n, ErrLimitExceeded
		}
		if errors.Is(perr, io.EOF) {
			return n, nil
		}
		if perr != nil {
			return n, perr
		}
	}
}

// Reader wraps an io.Reader and returns ErrLimitExceeded if the underlying
// stream produces more than max bytes.
type Reader struct {
	r         io.Reader
	remaining int64
	exceeded  bool
}

// NewReader returns a bounded Reader allowing at most max bytes.
func NewReader(r io.Reader, max int64) *Reader {
	if max < 0 {
		return &Reader{r: r, remaining: 0, exceeded: true}
	}
	return &Reader{r: r, remaining: max}
}

func (b *Reader) Read(p []byte) (int, error) {
	if b.exceeded {
		return 0, ErrLimitExceeded
	}
	if len(p) == 0 {
		return 0, nil
	}
	if b.remaining == 0 {
		var probe [1]byte
		for {
			pn, err := b.r.Read(probe[:])
			if pn > 0 {
				b.exceeded = true
				return 0, ErrLimitExceeded
			}
			if errors.Is(err, io.EOF) {
				return 0, io.EOF
			}
			if err != nil {
				return 0, err
			}
		}
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.r.Read(p)
	b.remaining -= int64(n)
	return n, err
}
