// Package backupfmt implements the self-contained ACBK encrypted backup
// container, manifest/tombstone serialization, and offline X25519 Recovery
// Key carriers (Bech32, 24-word BIP-39 mnemonic, and Argon2id passphrase wrap).
package backupfmt

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/aeadstream"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/klauspost/compress/zstd"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	acbkMagic          = "ACBK"
	acbkFormatByte     = 0x01
	acbkHeaderMaxBytes = 64 * 1024
	acbkFormatName     = "acbk"
	acbkFormatNum      = 1
	acbkCompression    = "zstd"
	acbkAEAD           = "xchacha20poly1305"

	acbkStreamInfo      = "aircreach/acbk/stream"
	acbkRecoveryEnvInfo = "aircreach/acbk/recovery-envelope"
	acbkTargetEnvInfo   = "aircreach/acbk/target-envelope"

	zstdWindowSize    = 8 << 20  // 8 MiB
	zstdMaxDecoderMem = 64 << 20 // 64 MiB
)

// Codec implements port.BackupCodec.
type Codec struct {
	IDs ids.IDs
}

var _ port.BackupCodec = (*Codec)(nil)

type recoveryEnvelopePlain struct {
	DEK         string `json:"dek"`
	CTLMaster   string `json:"ctl_master"`
	MasterKeyID string `json:"master_key_id"`
}

type targetEnvelopePlain struct {
	DEK string `json:"dek"`
}

// HubDecodeResult holds the decrypted Hub snapshot metadata and unwrapped ctl-master.
type HubDecodeResult struct {
	Header        port.ACBKHeader
	HeaderSHA256  string
	PayloadSHA256 string
	MasterKeyRaw  []byte // caller must clear
	MasterKeyID   string
}

type countingHashWriter struct {
	w io.Writer
	h interface {
		io.Writer
		Sum([]byte) []byte
	}
	n int64
}

func (c *countingHashWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	if n > 0 {
		c.n += int64(n)
		_, _ = c.h.Write(p[:n])
	}
	return n, err
}

// EncodeHubStream writes a complete ACBK container for a Hub control-plane
// snapshot in a single streaming pass (tar -> zstd -> aeadstream -> w).
func (c *Codec) EncodeHubStream(w io.Writer, r io.Reader, p port.HubEncodeParams) (port.HubEncodeResult, error) {
	if p.SnapshotID == "" || p.PolicyID == "" || p.InstallationID == "" || p.SchemaIdentity == "" {
		return port.HubEncodeResult{}, errors.New("acbk: missing required hub header fields")
	}
	if len(p.RecoveryPub) != 32 || p.RecoveryFP == "" {
		return port.HubEncodeResult{}, errors.New("acbk: invalid recovery public key")
	}
	if len(p.MasterKeyRaw) != 32 || p.MasterKeyID == "" {
		return port.HubEncodeResult{}, errors.New("acbk: invalid master key material")
	}

	dek := c.IDs.Secret(aeadstream.KeySize)
	defer clear(dek)
	salt := c.IDs.Secret(aeadstream.SaltSize)
	noncePrefix := c.IDs.Secret(aeadstream.NoncePrefixSize)

	schemaID := p.SchemaIdentity
	anchor := p.AuditAnchor
	hdr := port.ACBKHeader{
		Format:         acbkFormatName,
		Version:        acbkFormatNum,
		SnapshotID:     p.SnapshotID,
		PolicyID:       p.PolicyID,
		SourceKind:     string(dbackup.SourceHubControl),
		NodeID:         nil,
		CreatedAt:      p.CreatedAt,
		Compression:    acbkCompression,
		AEAD:           acbkAEAD,
		ChunkSize:      aeadstream.ChunkSize,
		StreamSalt:     base64.StdEncoding.EncodeToString(salt),
		NoncePrefix:    base64.StdEncoding.EncodeToString(noncePrefix),
		InstallationID: p.InstallationID,
		SchemaIdentity: &schemaID,
		AuditAnchor:    &anchor,
		Envelopes:      nil,
	}

	aad, err := headerEnvelopeAAD(hdr)
	if err != nil {
		return port.HubEncodeResult{}, err
	}
	env, err := c.sealRecoveryEnvelope(p.RecoveryPub, p.RecoveryFP, dek, p.MasterKeyRaw, p.MasterKeyID, aad)
	if err != nil {
		return port.HubEncodeResult{}, err
	}
	hdr.Envelopes = []port.ACBKEnvelope{env}

	hdrBytes, err := marshalCanonicalHeader(hdr)
	if err != nil {
		return port.HubEncodeResult{}, err
	}
	if len(hdrBytes) > acbkHeaderMaxBytes {
		return port.HubEncodeResult{}, errors.New("acbk: header exceeds 64 KiB limit")
	}

	var prefix [9]byte
	copy(prefix[:4], acbkMagic)
	prefix[4] = acbkFormatByte
	binary.BigEndian.PutUint32(prefix[5:9], uint32(len(hdrBytes)))

	hdrHash := sha256.New()
	hdrHash.Write(prefix[:])
	hdrHash.Write(hdrBytes)
	headerDigest := hdrHash.Sum(nil)

	cw := &countingHashWriter{w: w, h: sha256.New()}
	if _, err := cw.Write(prefix[:]); err != nil {
		return port.HubEncodeResult{}, err
	}
	if _, err := cw.Write(hdrBytes); err != nil {
		return port.HubEncodeResult{}, err
	}

	sw, err := aeadstream.NewWriter(cw, aeadstream.Params{
		Key:          dek,
		Salt:         [16]byte(salt),
		NoncePrefix:  [16]byte(noncePrefix),
		Info:         acbkStreamInfo,
		HeaderDigest: [32]byte(headerDigest),
	})
	if err != nil {
		return port.HubEncodeResult{}, err
	}

	zw, err := zstd.NewWriter(sw,
		zstd.WithEncoderLevel(zstd.SpeedDefault),
		zstd.WithEncoderConcurrency(1),
		zstd.WithWindowSize(zstdWindowSize),
	)
	if err != nil {
		return port.HubEncodeResult{}, err
	}

	payloadHash := sha256.New()
	if _, err := io.Copy(zw, io.TeeReader(r, payloadHash)); err != nil {
		_ = zw.Close()
		return port.HubEncodeResult{}, err
	}
	if err := zw.Close(); err != nil {
		return port.HubEncodeResult{}, err
	}
	if err := sw.Close(); err != nil {
		return port.HubEncodeResult{}, err
	}

	return port.HubEncodeResult{
		HeaderSHA256:     hex.EncodeToString(headerDigest),
		PayloadSHA256:    hex.EncodeToString(payloadHash.Sum(nil)),
		CiphertextSHA256: hex.EncodeToString(cw.h.Sum(nil)),
		CiphertextBytes:  cw.n,
	}, nil
}

// EncodeServiceStream writes a complete ACBK container for a service or
// host_paths snapshot wrapped with target_key in a single streaming pass.
func (c *Codec) EncodeServiceStream(w io.Writer, r io.Reader, p port.ServiceEncodeParams) (port.HubEncodeResult, error) {
	if p.SnapshotID == "" || p.PolicyID == "" || p.InstallationID == "" || p.NodeID == "" {
		return port.HubEncodeResult{}, errors.New("acbk: missing required service header fields")
	}
	switch dbackup.SourceKind(p.SourceKind) {
	case dbackup.SourceServiceDocker, dbackup.SourceServiceSystemdDir, dbackup.SourceHostPaths:
	default:
		return port.HubEncodeResult{}, fmt.Errorf("acbk: invalid service source_kind %q", p.SourceKind)
	}
	if len(p.TargetKey) != 32 {
		return port.HubEncodeResult{}, errors.New("acbk: invalid target_key length")
	}

	dek := c.IDs.Secret(aeadstream.KeySize)
	defer clear(dek)
	salt := c.IDs.Secret(aeadstream.SaltSize)
	noncePrefix := c.IDs.Secret(aeadstream.NoncePrefixSize)

	nodeID := p.NodeID
	hdr := port.ACBKHeader{
		Format:         acbkFormatName,
		Version:        acbkFormatNum,
		SnapshotID:     p.SnapshotID,
		PolicyID:       p.PolicyID,
		SourceKind:     p.SourceKind,
		NodeID:         &nodeID,
		CreatedAt:      p.CreatedAt,
		Compression:    acbkCompression,
		AEAD:           acbkAEAD,
		ChunkSize:      aeadstream.ChunkSize,
		StreamSalt:     base64.StdEncoding.EncodeToString(salt),
		NoncePrefix:    base64.StdEncoding.EncodeToString(noncePrefix),
		InstallationID: p.InstallationID,
		SchemaIdentity: nil,
		AuditAnchor:    nil,
		Envelopes:      nil,
	}

	aad, err := headerEnvelopeAAD(hdr)
	if err != nil {
		return port.HubEncodeResult{}, err
	}
	env, err := c.sealTargetEnvelope(p.TargetKey, dek, aad)
	if err != nil {
		return port.HubEncodeResult{}, err
	}
	hdr.Envelopes = []port.ACBKEnvelope{env}

	hdrBytes, err := marshalCanonicalHeader(hdr)
	if err != nil {
		return port.HubEncodeResult{}, err
	}
	if len(hdrBytes) > acbkHeaderMaxBytes {
		return port.HubEncodeResult{}, errors.New("acbk: header exceeds 64 KiB limit")
	}

	var prefix [9]byte
	copy(prefix[:4], acbkMagic)
	prefix[4] = acbkFormatByte
	binary.BigEndian.PutUint32(prefix[5:9], uint32(len(hdrBytes)))

	hdrHash := sha256.New()
	hdrHash.Write(prefix[:])
	hdrHash.Write(hdrBytes)
	headerDigest := hdrHash.Sum(nil)

	cw := &countingHashWriter{w: w, h: sha256.New()}
	if _, err := cw.Write(prefix[:]); err != nil {
		return port.HubEncodeResult{}, err
	}
	if _, err := cw.Write(hdrBytes); err != nil {
		return port.HubEncodeResult{}, err
	}

	sw, err := aeadstream.NewWriter(cw, aeadstream.Params{
		Key:          dek,
		Salt:         [16]byte(salt),
		NoncePrefix:  [16]byte(noncePrefix),
		Info:         acbkStreamInfo,
		HeaderDigest: [32]byte(headerDigest),
	})
	if err != nil {
		return port.HubEncodeResult{}, err
	}

	zw, err := zstd.NewWriter(sw,
		zstd.WithEncoderLevel(zstd.SpeedDefault),
		zstd.WithEncoderConcurrency(1),
		zstd.WithWindowSize(zstdWindowSize),
	)
	if err != nil {
		return port.HubEncodeResult{}, err
	}

	payloadHash := sha256.New()
	if _, err := io.Copy(zw, io.TeeReader(r, payloadHash)); err != nil {
		_ = zw.Close()
		return port.HubEncodeResult{}, err
	}
	if err := zw.Close(); err != nil {
		return port.HubEncodeResult{}, err
	}
	if err := sw.Close(); err != nil {
		return port.HubEncodeResult{}, err
	}

	return port.HubEncodeResult{
		HeaderSHA256:     hex.EncodeToString(headerDigest),
		PayloadSHA256:    hex.EncodeToString(payloadHash.Sum(nil)),
		CiphertextSHA256: hex.EncodeToString(cw.h.Sum(nil)),
		CiphertextBytes:  cw.n,
	}, nil
}

// DecodeServiceStream decrypts and decompresses a service/host_paths ACBK
// stream into w using the 32-byte target_key.
func (c *Codec) DecodeServiceStream(r io.Reader, w io.Writer, targetKey []byte) (port.ServiceDecodeResult, error) {
	return DecodeServiceStream(r, w, targetKey)
}

// DecodeServiceToTempFile streams ACBK ciphertext into a 0600 temp file under
// tempDir and returns its path only after full AEAD verification succeeds.
// On any error the temp file is removed before returning.
func (c *Codec) DecodeServiceToTempFile(r io.Reader, targetKey []byte, tempDir string) (string, error) {
	return DecodeServiceToTempFile(r, targetKey, tempDir)
}

// DecodeServiceToTempFile decrypts and AEAD-verifies an ACBK service stream into
// a 0600 temp file in tempDir, removing the file on any failure.
func DecodeServiceToTempFile(r io.Reader, targetKey []byte, tempDir string) (string, error) {
	if err := os.MkdirAll(tempDir, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(tempDir, "acbk-plain-*.tar")
	if err != nil {
		return "", err
	}
	path := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(path)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return "", err
	}
	_, derr := DecodeServiceStream(r, tmp, targetKey)
	if cerr := tmp.Close(); derr == nil && cerr != nil {
		derr = cerr
	}
	if derr != nil {
		_ = os.Remove(path)
		return "", derr
	}
	return path, nil
}

// DecodeServiceStream decrypts and decompresses a service/host_paths ACBK
// stream into w using the 32-byte target_key.
func DecodeServiceStream(r io.Reader, w io.Writer, targetKey []byte) (port.ServiceDecodeResult, error) {
	if len(targetKey) != 32 {
		return port.ServiceDecodeResult{}, errors.New("acbk: invalid target_key length")
	}
	hdr, headerDigest, err := readAndValidateHeader(r)
	if err != nil {
		return port.ServiceDecodeResult{}, err
	}
	if hdr.SourceKind == string(dbackup.SourceHubControl) {
		return port.ServiceDecodeResult{}, errors.New("acbk: expected service/host_paths source_kind, got hub_control")
	}
	if len(hdr.Envelopes) != 1 || hdr.Envelopes[0].Kind != string(dbackup.EnvelopeTargetKey) {
		return port.ServiceDecodeResult{}, errors.New("acbk: service snapshot must contain exactly one target_key envelope")
	}

	aad, err := headerEnvelopeAAD(hdr)
	if err != nil {
		return port.ServiceDecodeResult{}, err
	}
	dek, err := openTargetEnvelope(hdr.Envelopes[0], targetKey, aad)
	if err != nil {
		return port.ServiceDecodeResult{}, err
	}
	defer clear(dek)

	salt, err := base64.StdEncoding.DecodeString(hdr.StreamSalt)
	if err != nil || len(salt) != aeadstream.SaltSize {
		return port.ServiceDecodeResult{}, errors.New("acbk: invalid stream_salt")
	}
	noncePrefix, err := base64.StdEncoding.DecodeString(hdr.NoncePrefix)
	if err != nil || len(noncePrefix) != aeadstream.NoncePrefixSize {
		return port.ServiceDecodeResult{}, errors.New("acbk: invalid nonce_prefix")
	}

	sr, err := aeadstream.NewReader(r, aeadstream.Params{
		Key:          dek,
		Salt:         [16]byte(salt),
		NoncePrefix:  [16]byte(noncePrefix),
		Info:         acbkStreamInfo,
		HeaderDigest: [32]byte(headerDigest),
	})
	if err != nil {
		return port.ServiceDecodeResult{}, err
	}

	zr, err := zstd.NewReader(sr,
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxWindow(zstdWindowSize),
		zstd.WithDecoderMaxMemory(zstdMaxDecoderMem),
	)
	if err != nil {
		return port.ServiceDecodeResult{}, err
	}
	defer zr.Close()

	payloadHash := sha256.New()
	if _, err := io.Copy(io.MultiWriter(w, payloadHash), zr); err != nil {
		return port.ServiceDecodeResult{}, fmt.Errorf("acbk: stream decode: %w", err)
	}
	var tail [1]byte
	if n, err := sr.Read(tail[:]); n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
		return port.ServiceDecodeResult{}, fmt.Errorf("acbk: trailing or unauthenticated data after zstd stream: %v", err)
	}

	return port.ServiceDecodeResult{
		Header:        hdr,
		HeaderSHA256:  hex.EncodeToString(headerDigest),
		PayloadSHA256: hex.EncodeToString(payloadHash.Sum(nil)),
	}, nil
}

func (c *Codec) sealTargetEnvelope(targetKey, dek, aad []byte) (port.ACBKEnvelope, error) {
	wrapKey, err := hkdf.Key(sha256.New, targetKey, nil, acbkTargetEnvInfo, chacha20poly1305.KeySize)
	if err != nil {
		return port.ACBKEnvelope{}, err
	}
	defer clear(wrapKey)

	aead, err := chacha20poly1305.NewX(wrapKey)
	if err != nil {
		return port.ACBKEnvelope{}, err
	}
	nonce := c.IDs.Secret(chacha20poly1305.NonceSizeX)
	plain, err := json.Marshal(targetEnvelopePlain{DEK: base64.StdEncoding.EncodeToString(dek)})
	if err != nil {
		return port.ACBKEnvelope{}, err
	}
	defer clear(plain)
	sealed := aead.Seal(nil, nonce, plain, aad)

	fpSum := sha256.Sum256(targetKey)
	return port.ACBKEnvelope{
		Kind:   string(dbackup.EnvelopeTargetKey),
		KeyFP:  hex.EncodeToString(fpSum[:8]),
		Nonce:  base64.StdEncoding.EncodeToString(nonce),
		Sealed: base64.StdEncoding.EncodeToString(sealed),
	}, nil
}

func openTargetEnvelope(env port.ACBKEnvelope, targetKey, aad []byte) ([]byte, error) {
	wrapKey, err := hkdf.Key(sha256.New, targetKey, nil, acbkTargetEnvInfo, chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(wrapKey)

	aead, err := chacha20poly1305.NewX(wrapKey)
	if err != nil {
		return nil, err
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil || len(nonce) != chacha20poly1305.NonceSizeX {
		return nil, errors.New("acbk: invalid target envelope nonce")
	}
	sealed, err := base64.StdEncoding.DecodeString(env.Sealed)
	if err != nil {
		return nil, errors.New("acbk: invalid target envelope ciphertext")
	}
	plain, err := aead.Open(nil, nonce, sealed, aad)
	if err != nil {
		return nil, errors.New("acbk: target envelope authentication failed")
	}
	defer clear(plain)

	var p targetEnvelopePlain
	if err := jsonstrict.Decode(plain, &p); err != nil {
		return nil, fmt.Errorf("acbk: target envelope payload: %w", err)
	}
	dek, err := base64.StdEncoding.DecodeString(p.DEK)
	if err != nil || len(dek) != aeadstream.KeySize {
		return nil, errors.New("acbk: invalid dek in target envelope")
	}
	return dek, nil
}

// DecodeHubStream decrypts and decompresses a Hub ACBK stream into w using
// the offline 32-byte X25519 recovery seed.
func DecodeHubStream(r io.Reader, w io.Writer, recoverySeed []byte) (HubDecodeResult, error) {
	hdr, headerDigest, err := readAndValidateHeader(r)
	if err != nil {
		return HubDecodeResult{}, err
	}
	if hdr.SourceKind != string(dbackup.SourceHubControl) {
		return HubDecodeResult{}, fmt.Errorf("acbk: expected hub_control source_kind, got %q", hdr.SourceKind)
	}
	if len(hdr.Envelopes) != 1 || hdr.Envelopes[0].Kind != string(dbackup.EnvelopeRecoveryX25519) {
		return HubDecodeResult{}, errors.New("acbk: hub snapshot must contain exactly one recovery_x25519 envelope")
	}

	aad, err := headerEnvelopeAAD(hdr)
	if err != nil {
		return HubDecodeResult{}, err
	}
	dek, masterRaw, masterID, err := openRecoveryEnvelope(hdr.Envelopes[0], recoverySeed, aad)
	if err != nil {
		return HubDecodeResult{}, err
	}
	defer clear(dek)

	salt, err := base64.StdEncoding.DecodeString(hdr.StreamSalt)
	if err != nil || len(salt) != aeadstream.SaltSize {
		clear(masterRaw)
		return HubDecodeResult{}, errors.New("acbk: invalid stream_salt")
	}
	noncePrefix, err := base64.StdEncoding.DecodeString(hdr.NoncePrefix)
	if err != nil || len(noncePrefix) != aeadstream.NoncePrefixSize {
		clear(masterRaw)
		return HubDecodeResult{}, errors.New("acbk: invalid nonce_prefix")
	}

	sr, err := aeadstream.NewReader(r, aeadstream.Params{
		Key:          dek,
		Salt:         [16]byte(salt),
		NoncePrefix:  [16]byte(noncePrefix),
		Info:         acbkStreamInfo,
		HeaderDigest: [32]byte(headerDigest),
	})
	if err != nil {
		clear(masterRaw)
		return HubDecodeResult{}, err
	}

	zr, err := zstd.NewReader(sr,
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxWindow(zstdWindowSize),
		zstd.WithDecoderMaxMemory(zstdMaxDecoderMem),
	)
	if err != nil {
		clear(masterRaw)
		return HubDecodeResult{}, err
	}
	defer zr.Close()

	payloadHash := sha256.New()
	if _, err := io.Copy(io.MultiWriter(w, payloadHash), zr); err != nil {
		clear(masterRaw)
		return HubDecodeResult{}, fmt.Errorf("acbk: stream decode: %w", err)
	}
	// Drain sr to ensure final chunk authentication and no trailing bytes.
	var tail [1]byte
	if n, err := sr.Read(tail[:]); n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
		clear(masterRaw)
		return HubDecodeResult{}, fmt.Errorf("acbk: trailing or unauthenticated data after zstd stream: %v", err)
	}

	return HubDecodeResult{
		Header:        hdr,
		HeaderSHA256:  hex.EncodeToString(headerDigest),
		PayloadSHA256: hex.EncodeToString(payloadHash.Sum(nil)),
		MasterKeyRaw:  masterRaw,
		MasterKeyID:   masterID,
	}, nil
}

// VerifyCiphertextStream validates the ACBK header and computes full-object
// ciphertext SHA-256 and byte count without needing any decryption key.
func (c *Codec) VerifyCiphertextStream(r io.Reader) (port.ACBKHeader, string, string, int64, error) {
	ch := sha256.New()
	cr := &countReader{r: r, h: ch}

	hdr, headerDigest, err := readAndValidateHeader(cr)
	if err != nil {
		return port.ACBKHeader{}, "", "", 0, err
	}
	headerEnd := cr.n
	if _, err := io.Copy(io.Discard, cr); err != nil {
		return port.ACBKHeader{}, "", "", 0, err
	}
	total := cr.n
	// Must have at least one AEAD tag (16 bytes) of ciphertext after prefix + header.
	if total-headerEnd < int64(aeadstream.TagSize) {
		return port.ACBKHeader{}, "", "", 0, errors.New("acbk: truncated ciphertext stream")
	}
	return hdr, hex.EncodeToString(headerDigest), hex.EncodeToString(ch.Sum(nil)), total, nil
}

type countReader struct {
	r io.Reader
	h interface {
		io.Writer
		Sum([]byte) []byte
	}
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.n += int64(n)
		_, _ = c.h.Write(p[:n])
	}
	return n, err
}

func readAndValidateHeader(r io.Reader) (port.ACBKHeader, []byte, error) {
	var prefix [9]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return port.ACBKHeader{}, nil, fmt.Errorf("acbk: read prefix: %w", err)
	}
	if string(prefix[:4]) != acbkMagic {
		return port.ACBKHeader{}, nil, errors.New("acbk: invalid magic")
	}
	if prefix[4] != acbkFormatByte {
		return port.ACBKHeader{}, nil, fmt.Errorf("acbk: unsupported format byte %d", prefix[4])
	}
	hdrLen := binary.BigEndian.Uint32(prefix[5:9])
	if hdrLen == 0 || hdrLen > acbkHeaderMaxBytes {
		return port.ACBKHeader{}, nil, fmt.Errorf("acbk: invalid header length %d", hdrLen)
	}
	hdrBytes := make([]byte, hdrLen)
	if _, err := io.ReadFull(r, hdrBytes); err != nil {
		return port.ACBKHeader{}, nil, fmt.Errorf("acbk: read header: %w", err)
	}
	var hdr port.ACBKHeader
	if err := jsonstrict.Decode(hdrBytes, &hdr); err != nil {
		return port.ACBKHeader{}, nil, fmt.Errorf("acbk: header JSON: %w", err)
	}
	if err := validateHeader(hdr); err != nil {
		return port.ACBKHeader{}, nil, err
	}
	// Verify canonical encoding matches exact bytes on wire.
	canon, err := marshalCanonicalHeader(hdr)
	if err != nil {
		return port.ACBKHeader{}, nil, err
	}
	if !bytes.Equal(hdrBytes, canon) {
		return port.ACBKHeader{}, nil, errors.New("acbk: header is not canonical JSON")
	}

	h := sha256.New()
	h.Write(prefix[:])
	h.Write(hdrBytes)
	return hdr, h.Sum(nil), nil
}

func validateHeader(h port.ACBKHeader) error {
	if h.Format != acbkFormatName {
		return fmt.Errorf("acbk: invalid format %q", h.Format)
	}
	if h.Version != acbkFormatNum {
		return fmt.Errorf("acbk: unsupported format number %d", h.Version)
	}
	if h.SnapshotID == "" || h.PolicyID == "" || h.InstallationID == "" {
		return errors.New("acbk: missing snapshot_id, policy_id, or installation_id")
	}
	if h.Compression != acbkCompression {
		return fmt.Errorf("acbk: unsupported compression %q", h.Compression)
	}
	if h.AEAD != acbkAEAD {
		return fmt.Errorf("acbk: unsupported aead %q", h.AEAD)
	}
	if h.ChunkSize != aeadstream.ChunkSize {
		return fmt.Errorf("acbk: unsupported chunk_size %d", h.ChunkSize)
	}
	if len(h.Envelopes) != 1 {
		return fmt.Errorf("acbk: expected 1 envelope, got %d", len(h.Envelopes))
	}
	switch dbackup.SourceKind(h.SourceKind) {
	case dbackup.SourceHubControl:
		if h.NodeID != nil || h.SchemaIdentity == nil || *h.SchemaIdentity == "" || h.AuditAnchor == nil {
			return errors.New("acbk: hub_control header missing schema_identity or audit_anchor")
		}
		if h.Envelopes[0].Kind != string(dbackup.EnvelopeRecoveryX25519) {
			return errors.New("acbk: hub_control requires recovery_x25519 envelope")
		}
	case dbackup.SourceServiceDocker, dbackup.SourceServiceSystemdDir, dbackup.SourceHostPaths:
		if h.NodeID == nil || *h.NodeID == "" {
			return errors.New("acbk: service/host_paths header requires node_id")
		}
		if h.Envelopes[0].Kind != string(dbackup.EnvelopeTargetKey) {
			return errors.New("acbk: service/host_paths snapshot requires target_key envelope")
		}
	default:
		return fmt.Errorf("acbk: unknown source_kind %q", h.SourceKind)
	}
	return nil
}

// marshalCanonicalHeader encodes h with sorted keys and no extraneous whitespace.
func marshalCanonicalHeader(h port.ACBKHeader) ([]byte, error) {
	raw, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	var generic any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return nil, err
	}
	return json.Marshal(generic)
}

func headerEnvelopeAAD(h port.ACBKHeader) ([]byte, error) {
	h.Envelopes = nil
	canon, err := marshalCanonicalHeader(h)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(canon)
	return sum[:], nil
}

func (c *Codec) sealRecoveryEnvelope(recPub []byte, recFP string, dek, masterRaw []byte, masterID string, aad []byte) (port.ACBKEnvelope, error) {
	peerPub, err := ecdh.X25519().NewPublicKey(recPub)
	if err != nil {
		return port.ACBKEnvelope{}, fmt.Errorf("acbk: recovery pub: %w", err)
	}
	ephSeed := c.IDs.Secret(32)
	defer clear(ephSeed)
	ephPriv, err := ecdh.X25519().NewPrivateKey(ephSeed)
	if err != nil {
		return port.ACBKEnvelope{}, err
	}
	ephPub := ephPriv.PublicKey().Bytes()

	shared, err := ephPriv.ECDH(peerPub)
	if err != nil {
		return port.ACBKEnvelope{}, err
	}
	defer clear(shared)

	salt := append(append([]byte(nil), ephPub...), recPub...)
	wrapKey, err := hkdf.Key(sha256.New, shared, salt, acbkRecoveryEnvInfo, chacha20poly1305.KeySize)
	if err != nil {
		return port.ACBKEnvelope{}, err
	}
	defer clear(wrapKey)

	aead, err := chacha20poly1305.NewX(wrapKey)
	if err != nil {
		return port.ACBKEnvelope{}, err
	}
	nonce := c.IDs.Secret(chacha20poly1305.NonceSizeX)
	plain, err := json.Marshal(recoveryEnvelopePlain{
		DEK:         base64.StdEncoding.EncodeToString(dek),
		CTLMaster:   base64.StdEncoding.EncodeToString(masterRaw),
		MasterKeyID: masterID,
	})
	if err != nil {
		return port.ACBKEnvelope{}, err
	}
	defer clear(plain)

	sealed := aead.Seal(nil, nonce, plain, aad)
	return port.ACBKEnvelope{
		Kind:        string(dbackup.EnvelopeRecoveryX25519),
		RecipientFP: recFP,
		EphPub:      base64.StdEncoding.EncodeToString(ephPub),
		Nonce:       base64.StdEncoding.EncodeToString(nonce),
		Sealed:      base64.StdEncoding.EncodeToString(sealed),
	}, nil
}

func openRecoveryEnvelope(env port.ACBKEnvelope, recoverySeed, aad []byte) (dek, masterRaw []byte, masterID string, err error) {
	priv, err := ecdh.X25519().NewPrivateKey(recoverySeed)
	if err != nil {
		return nil, nil, "", fmt.Errorf("acbk: invalid recovery seed: %w", err)
	}
	recPub := priv.PublicKey().Bytes()
	if env.RecipientFP == "" {
		return nil, nil, "", errors.New("acbk: envelope missing recipient_fp")
	}
	if env.RecipientFP != Fingerprint(recPub) {
		return nil, nil, "", fmt.Errorf("acbk: recovery key fingerprint %s does not match envelope recipient %s", Fingerprint(recPub), env.RecipientFP)
	}
	ephPubBytes, err := base64.StdEncoding.DecodeString(env.EphPub)
	if err != nil || len(ephPubBytes) != 32 {
		return nil, nil, "", errors.New("acbk: invalid eph_pub")
	}
	ephPub, err := ecdh.X25519().NewPublicKey(ephPubBytes)
	if err != nil {
		return nil, nil, "", fmt.Errorf("acbk: invalid eph_pub: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil || len(nonce) != chacha20poly1305.NonceSizeX {
		return nil, nil, "", errors.New("acbk: invalid envelope nonce")
	}
	sealed, err := base64.StdEncoding.DecodeString(env.Sealed)
	if err != nil {
		return nil, nil, "", errors.New("acbk: invalid envelope sealed bytes")
	}

	shared, err := priv.ECDH(ephPub)
	if err != nil {
		return nil, nil, "", err
	}
	defer clear(shared)

	salt := append(append([]byte(nil), ephPubBytes...), recPub...)
	wrapKey, err := hkdf.Key(sha256.New, shared, salt, acbkRecoveryEnvInfo, chacha20poly1305.KeySize)
	if err != nil {
		return nil, nil, "", err
	}
	defer clear(wrapKey)

	aead, err := chacha20poly1305.NewX(wrapKey)
	if err != nil {
		return nil, nil, "", err
	}
	plain, err := aead.Open(nil, nonce, sealed, aad)
	if err != nil {
		return nil, nil, "", errors.New("acbk: failed to open recovery envelope")
	}
	defer clear(plain)

	var ep recoveryEnvelopePlain
	if err := jsonstrict.Decode(plain, &ep); err != nil {
		return nil, nil, "", fmt.Errorf("acbk: envelope payload: %w", err)
	}
	dek, err = base64.StdEncoding.DecodeString(ep.DEK)
	if err != nil || len(dek) != aeadstream.KeySize {
		return nil, nil, "", errors.New("acbk: invalid DEK in envelope")
	}
	masterRaw, err = base64.StdEncoding.DecodeString(ep.CTLMaster)
	if err != nil || len(masterRaw) != 32 {
		clear(dek)
		return nil, nil, "", errors.New("acbk: invalid ctl_master in envelope")
	}
	if ep.MasterKeyID == "" {
		clear(dek)
		clear(masterRaw)
		return nil, nil, "", errors.New("acbk: envelope missing master_key_id")
	}
	return dek, masterRaw, ep.MasterKeyID, nil
}

// MarshalManifest encodes m canonically and returns its bytes and SHA-256 hex digest.
func (c *Codec) MarshalManifest(m port.ACBKManifest) ([]byte, string, error) {
	return MarshalManifest(m)
}

// MarshalManifest encodes m canonically and returns its bytes and SHA-256 hex digest.
func MarshalManifest(m port.ACBKManifest) ([]byte, string, error) {
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:]), nil
}

// UnmarshalManifest strictly decodes a manifest JSON payload.
func (c *Codec) UnmarshalManifest(raw []byte) (port.ACBKManifest, error) {
	return UnmarshalManifest(raw)
}

// UnmarshalManifest strictly decodes a manifest JSON payload.
func UnmarshalManifest(raw []byte) (port.ACBKManifest, error) {
	var m port.ACBKManifest
	if err := jsonstrict.Decode(raw, &m); err != nil {
		return port.ACBKManifest{}, fmt.Errorf("acbk: manifest: %w", err)
	}
	if m.SnapshotID == "" || m.PolicyID == "" || m.ObjectKey == "" || m.HeaderSHA256 == "" || m.PayloadSHA256 == "" || m.CiphertextSHA256 == "" || m.CiphertextBytes <= 0 || m.PrevManifestSHA256 == "" {
		return port.ACBKManifest{}, errors.New("acbk: manifest missing required fields")
	}
	return m, nil
}

// MarshalTombstone encodes t as JSON.
func (c *Codec) MarshalTombstone(t port.ACBKTombstone) ([]byte, error) {
	return json.Marshal(t)
}

// UnmarshalTombstone strictly decodes a tombstone JSON payload.
func (c *Codec) UnmarshalTombstone(raw []byte) (port.ACBKTombstone, error) {
	var t port.ACBKTombstone
	if err := jsonstrict.Decode(raw, &t); err != nil {
		return port.ACBKTombstone{}, fmt.Errorf("acbk: tombstone: %w", err)
	}
	return t, nil
}
