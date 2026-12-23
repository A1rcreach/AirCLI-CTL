package aeadstream

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"testing"
)

func testParams() Params {
	key := make([]byte, KeySize)
	for i := range key {
		key[i] = byte(i + 1)
	}
	var salt [SaltSize]byte
	for i := range salt {
		salt[i] = byte(0xA0 + i)
	}
	var prefix [NoncePrefixSize]byte
	for i := range prefix {
		prefix[i] = byte(0xB0 + i)
	}
	return Params{
		Key:          key,
		Salt:         salt,
		NoncePrefix:  prefix,
		Info:         "aircreach/test/stream",
		HeaderDigest: sha256.Sum256([]byte("canonical-header")),
	}
}

func sealBytes(t *testing.T, p Params, plain []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := NewWriter(&buf, p)
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	// Write in odd-sized pieces to exercise buffering.
	const step = 137
	for off := 0; off < len(plain); off += step {
		end := min(off+step, len(plain))
		if _, err := w.Write(plain[off:end]); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return buf.Bytes()
}

func openBytes(p Params, ct []byte) ([]byte, error) {
	r, err := NewReader(bytes.NewReader(ct), p)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

func TestRoundTripBoundaries(t *testing.T) {
	p := testParams()
	sizes := []int{
		0,
		1,
		17,
		ChunkSize - 1,
		ChunkSize,
		ChunkSize + 1,
		2*ChunkSize - 1,
		2 * ChunkSize,
		2*ChunkSize + 1,
		3*ChunkSize + 512,
	}

	for _, sz := range sizes {
		plain := make([]byte, sz)
		for i := range plain {
			plain[i] = byte((i*31 + 7) & 0xff)
		}
		ct := sealBytes(t, p, plain)
		got, err := openBytes(p, ct)
		if err != nil {
			t.Fatalf("size %d: open failed: %v", sz, err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("size %d: plaintext mismatch (got %d bytes)", sz, len(got))
		}
	}
}

func TestTamperingTruncationReorderingTrailing(t *testing.T) {
	p := testParams()
	plain := make([]byte, 2*ChunkSize+123)
	for i := range plain {
		plain[i] = byte(i)
	}
	ct := sealBytes(t, p, plain)

	// 1. Empty ciphertext -> ErrTruncated.
	if _, err := openBytes(p, nil); !errors.Is(err, ErrTruncated) {
		t.Fatalf("empty ct: got %v, want ErrTruncated", err)
	}

	// 2. Truncated to < TagSize -> ErrTruncated.
	if _, err := openBytes(p, ct[:TagSize-1]); !errors.Is(err, ErrTruncated) {
		t.Fatalf("short ct: got %v, want ErrTruncated", err)
	}

	// 3. Truncated at exact chunk boundary (missing final chunk) -> ErrAuthFailed.
	if _, err := openBytes(p, ct[:cipherChunkSize]); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("missing final chunk: got %v, want ErrAuthFailed", err)
	}

	// 4. Trailing byte after final chunk -> ErrAuthFailed.
	trailing := append(append([]byte(nil), ct...), 0x00)
	if _, err := openBytes(p, trailing); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("trailing byte: got %v, want ErrAuthFailed", err)
	}

	// 5. Trailing byte after exact 64 KiB single-chunk stream -> ErrAuthFailed.
	exactOne := sealBytes(t, p, make([]byte, ChunkSize))
	if _, err := openBytes(p, append(exactOne, 0x42)); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("trailing after exact chunk: got %v, want ErrAuthFailed", err)
	}

	// 6. Bit flip in ciphertext -> ErrAuthFailed.
	flipped := append([]byte(nil), ct...)
	flipped[len(flipped)/2] ^= 0x01
	if _, err := openBytes(p, flipped); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("bit flip: got %v, want ErrAuthFailed", err)
	}

	// 7. Reorder chunk 0 and chunk 1 -> ErrAuthFailed.
	reordered := append([]byte(nil), ct...)
	copy(reordered[:cipherChunkSize], ct[cipherChunkSize:2*cipherChunkSize])
	copy(reordered[cipherChunkSize:2*cipherChunkSize], ct[:cipherChunkSize])
	if _, err := openBytes(p, reordered); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("reordered chunks: got %v, want ErrAuthFailed", err)
	}

	// 8. Wrong HeaderDigest -> ErrAuthFailed.
	badHeader := p
	badHeader.HeaderDigest = sha256.Sum256([]byte("other-header"))
	if _, err := openBytes(badHeader, ct); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("wrong header digest: got %v, want ErrAuthFailed", err)
	}

	// 9. Wrong Key -> ErrAuthFailed.
	badKey := p
	badKey.Key = append([]byte(nil), p.Key...)
	badKey.Key[0] ^= 0xff
	if _, err := openBytes(badKey, ct); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("wrong key: got %v, want ErrAuthFailed", err)
	}

	// 10. Wrong Info -> ErrAuthFailed.
	badInfo := p
	badInfo.Info = "aircreach/other/stream"
	if _, err := openBytes(badInfo, ct); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("wrong info: got %v, want ErrAuthFailed", err)
	}
}

func TestInvalidParams(t *testing.T) {
	p := testParams()
	if _, err := NewWriter(nil, p); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("nil writer: %v", err)
	}
	if _, err := NewReader(nil, p); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("nil reader: %v", err)
	}
	badKey := p
	badKey.Key = []byte("short")
	if _, err := NewWriter(&bytes.Buffer{}, badKey); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("short key: %v", err)
	}
	badInfo := p
	badInfo.Info = ""
	if _, err := NewWriter(&bytes.Buffer{}, badInfo); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("empty info: %v", err)
	}
}
