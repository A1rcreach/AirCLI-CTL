// Package aeadstream implements 64 KiB chunked XChaCha20-Poly1305 streaming
// encryption and decryption following the Rogaway/age STREAM construction.
//
// Each chunk i uses a 24-byte nonce:
//
//	nonce_i = nonce_prefix(16B) || uint56_BE(i)(7B) || final_flag(1B)
//
// where final_flag is 0x00 for non-final chunks and 0x01 for the final chunk.
// Chunk 0 binds the caller's HeaderDigest as AAD; subsequent chunks bind
// SHA256(HeaderDigest || uint64_BE(i)). All randomness is supplied explicitly
// by the caller via Params so this package remains a pure L0 primitive.
package aeadstream

import (
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// ChunkSize is the fixed plaintext chunk size (64 KiB).
	ChunkSize = 64 * 1024
	// KeySize is the required input key length (32 bytes).
	KeySize = 32
	// SaltSize is the HKDF salt length (16 bytes).
	SaltSize = 16
	// NoncePrefixSize is the per-stream nonce prefix length (16 bytes).
	NoncePrefixSize = 16
	// TagSize is the Poly1305 authentication tag overhead (16 bytes).
	TagSize = chacha20poly1305.Overhead
	// MaxChunkIndex is the maximum 56-bit chunk index.
	MaxChunkIndex = (uint64(1) << 56) - 1

	cipherChunkSize = ChunkSize + TagSize
)

var (
	// ErrInvalidParams reports missing or malformed stream parameters.
	ErrInvalidParams = errors.New("aeadstream: invalid parameters")
	// ErrAuthFailed reports an authentication or integrity failure.
	ErrAuthFailed = errors.New("aeadstream: authentication failed")
	// ErrTruncated reports an unexpected EOF before a final authenticated chunk.
	ErrTruncated = errors.New("aeadstream: stream truncated")
	// ErrChunkLimit reports exceeding the 56-bit chunk counter.
	ErrChunkLimit = errors.New("aeadstream: chunk index limit exceeded")
	// ErrClosed reports a write to an already-closed Writer.
	ErrClosed = errors.New("aeadstream: writer closed")
)

// Params configures a STREAM Writer or Reader.
type Params struct {
	Key          []byte
	Salt         [SaltSize]byte
	NoncePrefix  [NoncePrefixSize]byte
	Info         string
	HeaderDigest [sha256.Size]byte
}

var (
	plainPool = sync.Pool{
		New: func() any {
			b := make([]byte, ChunkSize)
			return &b
		},
	}
	cipherPool = sync.Pool{
		New: func() any {
			// +1 byte for Reader lookahead to distinguish non-final from final chunks.
			b := make([]byte, cipherChunkSize+1)
			return &b
		},
	}
)

func deriveAEAD(p Params) (cipher.AEAD, error) {
	if len(p.Key) != KeySize || p.Info == "" {
		return nil, ErrInvalidParams
	}
	streamKey, err := hkdf.Key(sha256.New, p.Key, p.Salt[:], p.Info, KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(streamKey)
	return chacha20poly1305.NewX(streamKey)
}

func makeNonce(dst *[chacha20poly1305.NonceSizeX]byte, prefix [NoncePrefixSize]byte, index uint64, final bool) {
	copy(dst[:NoncePrefixSize], prefix[:])
	// Big-endian 56-bit chunk index in bytes 16..22.
	dst[16] = byte(index >> 48)
	dst[17] = byte(index >> 40)
	dst[18] = byte(index >> 32)
	dst[19] = byte(index >> 24)
	dst[20] = byte(index >> 16)
	dst[21] = byte(index >> 8)
	dst[22] = byte(index)
	if final {
		dst[23] = 0x01
	} else {
		dst[23] = 0x00
	}
}

func makeAAD(dst *[sha256.Size]byte, headerDigest [sha256.Size]byte, index uint64) []byte {
	if index == 0 {
		*dst = headerDigest
		return dst[:]
	}
	var in [sha256.Size + 8]byte
	copy(in[:sha256.Size], headerDigest[:])
	binary.BigEndian.PutUint64(in[sha256.Size:], index)
	*dst = sha256.Sum256(in[:])
	return dst[:]
}

// Writer encrypts plaintext written to it in 64 KiB STREAM chunks into an
// underlying io.Writer. Callers must call Close to emit the final chunk.
type Writer struct {
	dst          io.Writer
	aead         cipher.AEAD
	noncePrefix  [NoncePrefixSize]byte
	headerDigest [sha256.Size]byte

	plainPtr  *[]byte
	cipherPtr *[]byte
	plainLen  int
	index     uint64
	closed    bool
	err       error
}

// NewWriter constructs a streaming AEAD Writer.
func NewWriter(dst io.Writer, p Params) (*Writer, error) {
	if dst == nil {
		return nil, ErrInvalidParams
	}
	aead, err := deriveAEAD(p)
	if err != nil {
		return nil, err
	}
	return &Writer{
		dst:          dst,
		aead:         aead,
		noncePrefix:  p.NoncePrefix,
		headerDigest: p.HeaderDigest,
		plainPtr:     plainPool.Get().(*[]byte),
		cipherPtr:    cipherPool.Get().(*[]byte),
	}, nil
}

// Write buffers plaintext and flushes full non-final chunks whenever more bytes
// follow, ensuring the final chunk is always sealed with final_flag = 0x01 on Close.
func (w *Writer) Write(p []byte) (int, error) {
	if w.closed {
		return 0, ErrClosed
	}
	if w.err != nil {
		return 0, w.err
	}
	if len(p) == 0 {
		return 0, nil
	}

	buf := *w.plainPtr
	written := 0
	for len(p) > 0 {
		// Flush only when buffer is already full AND more plaintext is arriving.
		if w.plainLen == ChunkSize {
			if err := w.flushChunk(false); err != nil {
				w.err = err
				return written, err
			}
		}
		n := copy(buf[w.plainLen:], p)
		w.plainLen += n
		written += n
		p = p[n:]
	}
	return written, nil
}

// Close seals and writes the final chunk (even for a 0-byte stream) and
// releases pooled buffers.
func (w *Writer) Close() error {
	if w.closed {
		return w.err
	}
	w.closed = true
	defer w.releaseBuffers()
	if w.err != nil {
		return w.err
	}
	if err := w.flushChunk(true); err != nil {
		w.err = err
		return err
	}
	return nil
}

func (w *Writer) flushChunk(final bool) error {
	if w.index > MaxChunkIndex {
		return ErrChunkLimit
	}
	var nonce [chacha20poly1305.NonceSizeX]byte
	var aad [sha256.Size]byte
	makeNonce(&nonce, w.noncePrefix, w.index, final)
	aadSlice := makeAAD(&aad, w.headerDigest, w.index)

	plain := (*w.plainPtr)[:w.plainLen]
	ct := w.aead.Seal((*w.cipherPtr)[:0], nonce[:], plain, aadSlice)
	if _, err := w.dst.Write(ct); err != nil {
		return err
	}
	w.plainLen = 0
	w.index++
	return nil
}

func (w *Writer) releaseBuffers() {
	if w.plainPtr != nil {
		clear(*w.plainPtr)
		plainPool.Put(w.plainPtr)
		w.plainPtr = nil
	}
	if w.cipherPtr != nil {
		clear(*w.cipherPtr)
		cipherPool.Put(w.cipherPtr)
		w.cipherPtr = nil
	}
}

// Reader decrypts and authenticates a STREAM ciphertext from an underlying io.Reader.
type Reader struct {
	src          io.Reader
	aead         cipher.AEAD
	noncePrefix  [NoncePrefixSize]byte
	headerDigest [sha256.Size]byte

	plainPtr  *[]byte
	cipherPtr *[]byte
	plainOff  int
	plainEnd  int
	lookahead byte
	hasLook   bool
	index     uint64
	done      bool
	err       error
}

// NewReader constructs a streaming AEAD Reader.
func NewReader(src io.Reader, p Params) (*Reader, error) {
	if src == nil {
		return nil, ErrInvalidParams
	}
	aead, err := deriveAEAD(p)
	if err != nil {
		return nil, err
	}
	return &Reader{
		src:          src,
		aead:         aead,
		noncePrefix:  p.NoncePrefix,
		headerDigest: p.HeaderDigest,
		plainPtr:     plainPool.Get().(*[]byte),
		cipherPtr:    cipherPool.Get().(*[]byte),
	}, nil
}

// Read returns decrypted plaintext, authenticating every chunk and rejecting
// truncation, reordering, tampering, and trailing data after the final chunk.
func (r *Reader) Read(p []byte) (int, error) {
	for {
		if r.plainOff < r.plainEnd {
			n := copy(p, (*r.plainPtr)[r.plainOff:r.plainEnd])
			r.plainOff += n
			return n, nil
		}
		if r.err != nil {
			return 0, r.err
		}
		if r.done {
			return 0, io.EOF
		}
		if err := r.readNextChunk(); err != nil {
			r.err = err
			r.releaseBuffers()
			return 0, err
		}
	}
}

// Close releases pooled buffers early if the caller stops reading before EOF.
func (r *Reader) Close() error {
	r.releaseBuffers()
	return nil
}

func (r *Reader) readNextChunk() error {
	if r.index > MaxChunkIndex {
		return ErrChunkLimit
	}
	cbuf := *r.cipherPtr // length = cipherChunkSize + 1
	off := 0
	if r.hasLook {
		cbuf[0] = r.lookahead
		off = 1
		r.hasLook = false
	}

	n, err := io.ReadFull(r.src, cbuf[off:])
	total := off + n

	var final bool
	switch {
	case err == nil:
		// Read a full cipherChunkSize + 1 bytes: more data follows, so this chunk
		// MUST be non-final; save the lookahead byte for the next chunk.
		r.lookahead = cbuf[cipherChunkSize]
		r.hasLook = true
		total = cipherChunkSize
		final = false
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		// Reached EOF: this MUST be the final chunk.
		if total < TagSize {
			return ErrTruncated
		}
		final = true
	default:
		return err
	}

	var nonce [chacha20poly1305.NonceSizeX]byte
	var aad [sha256.Size]byte
	makeNonce(&nonce, r.noncePrefix, r.index, final)
	aadSlice := makeAAD(&aad, r.headerDigest, r.index)

	plain, openErr := r.aead.Open((*r.plainPtr)[:0], nonce[:], cbuf[:total], aadSlice)
	if openErr != nil {
		return ErrAuthFailed
	}

	r.plainOff = 0
	r.plainEnd = len(plain)
	r.index++
	if final {
		r.done = true
		if r.plainEnd == 0 {
			r.releaseBuffers()
			return io.EOF
		}
	}
	return nil
}

func (r *Reader) releaseBuffers() {
	if r.plainPtr != nil {
		clear(*r.plainPtr)
		plainPool.Put(r.plainPtr)
		r.plainPtr = nil
	}
	if r.cipherPtr != nil {
		clear(*r.cipherPtr)
		cipherPool.Put(r.cipherPtr)
		r.cipherPtr = nil
	}
}
