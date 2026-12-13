package hostfake

import (
	"bytes"
	"errors"
	"sync"

	ctlport "github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// Sealer is a fake master key: the "ciphertext" is the binding followed
// by the value XORed behind a header, so it never contains the plaintext
// and opens only under the binding it was sealed for.
type Sealer struct {
	mu     sync.Mutex
	Sealed int
}

var sealHeader = []byte("FAKESEAL\n")

// Seal implements port.Sealer.
func (s *Sealer) Seal(b ctlport.Binding, plaintext []byte) ([]byte, error) {
	s.mu.Lock()
	s.Sealed++
	s.mu.Unlock()
	ad := b.AdditionalData()
	out := append(append([]byte{}, sealHeader...), byte(len(ad)))
	return append(append(out, ad...), xor(plaintext)...), nil
}

// Open implements port.Sealer.
func (s *Sealer) Open(b ctlport.Binding, sealed []byte) ([]byte, error) {
	rest, ok := bytes.CutPrefix(sealed, sealHeader)
	ad := b.AdditionalData()
	if !ok || len(rest) < 1+len(ad) || int(rest[0]) != len(ad) || !bytes.Equal(rest[1:1+len(ad)], ad) {
		return nil, errors.New("sealed record does not open here")
	}
	return xor(rest[1+len(ad):]), nil
}
