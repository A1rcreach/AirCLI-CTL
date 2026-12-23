package backupfmt_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/backupfmt"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

func TestServiceStreamRoundTripAndRejects(t *testing.T) {
	t.Parallel()
	codec := &backupfmt.Codec{IDs: ids.Random{Clock: clock.System{}}}
	key := bytes.Repeat([]byte{0x42}, 32)
	wrongKey := bytes.Repeat([]byte{0x24}, 32)
	payload := []byte(strings.Repeat("deterministic-tar-content-0123456789\n", 512))

	for _, kind := range []string{"service_docker", "service_systemd_dir", "host_paths"} {
		t.Run(kind, func(t *testing.T) {
			var enc bytes.Buffer
			res, err := codec.EncodeServiceStream(&enc, bytes.NewReader(payload), port.ServiceEncodeParams{
				SnapshotID:     "snap-1",
				PolicyID:       "pol-1",
				SourceKind:     kind,
				NodeID:         "spoke-1",
				CreatedAt:      1798000000,
				InstallationID: "inst-1",
				TargetKey:      key,
			})
			if err != nil {
				t.Fatalf("EncodeServiceStream(%s): %v", kind, err)
			}
			if res.CiphertextBytes != int64(enc.Len()) || res.CiphertextSHA256 == "" || res.HeaderSHA256 == "" {
				t.Fatalf("unexpected encode result: %+v (len=%d)", res, enc.Len())
			}

			// Valid round-trip.
			var dec bytes.Buffer
			dres, err := codec.DecodeServiceStream(bytes.NewReader(enc.Bytes()), &dec, key)
			if err != nil {
				t.Fatalf("DecodeServiceStream(%s): %v", kind, err)
			}
			if !bytes.Equal(dec.Bytes(), payload) {
				t.Fatalf("decoded payload mismatch: got %d bytes, want %d", dec.Len(), len(payload))
			}
			if dres.Header.SourceKind != kind || dres.Header.NodeID == nil || *dres.Header.NodeID != "spoke-1" {
				t.Fatalf("unexpected decoded header: %+v", dres.Header)
			}

			// Wrong key must fail.
			var decWrong bytes.Buffer
			if _, err := codec.DecodeServiceStream(bytes.NewReader(enc.Bytes()), &decWrong, wrongKey); err == nil {
				t.Fatalf("expected wrong target key to fail")
			}

			// Tampered ciphertext must fail.
			tampered := append([]byte(nil), enc.Bytes()...)
			tampered[len(tampered)-1] ^= 0xff
			var decTamper bytes.Buffer
			if _, err := codec.DecodeServiceStream(bytes.NewReader(tampered), &decTamper, key); err == nil {
				t.Fatalf("expected tampered ciphertext to fail")
			}

			// Raw .tar.gz header must be rejected.
			gzipBytes := []byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03}
			var decGz bytes.Buffer
			if _, err := codec.DecodeServiceStream(bytes.NewReader(gzipBytes), &decGz, key); err == nil {
				t.Fatalf("expected raw gzip stream to be rejected")
			}
		})
	}
}

func TestDecodeServiceToTempFileVerifiedAndCleanedOnTamper(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{0x42}, 32)
	plain := []byte("deterministic-service-tar-payload")
	var enc bytes.Buffer
	if _, err := (&backupfmt.Codec{IDs: ids.Random{Clock: clock.System{}}}).EncodeServiceStream(&enc, bytes.NewReader(plain), port.ServiceEncodeParams{
		SnapshotID:     "snap-1",
		PolicyID:       "pol-1",
		SourceKind:     "service_docker",
		NodeID:         "spoke-1",
		CreatedAt:      1798000000,
		InstallationID: "inst-1",
		TargetKey:      key,
	}); err != nil {
		t.Fatalf("EncodeServiceStream: %v", err)
	}

	dir := filepath.Join(t.TempDir(), "nested-acbk")
	path, err := backupfmt.DecodeServiceToTempFile(bytes.NewReader(enc.Bytes()), key, dir)
	if err != nil {
		t.Fatalf("DecodeServiceToTempFile: %v", err)
	}
	defer os.Remove(path)

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("perm=%o want 0600", perm)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("decoded mismatch: got=%q err=%v", got, err)
	}

	// Tampered ciphertext must fail and leave no residual acbk-plain-*.tar file.
	tampered := append([]byte(nil), enc.Bytes()...)
	tampered[len(tampered)-1] ^= 0xff
	badDir := t.TempDir()
	if badPath, err := backupfmt.DecodeServiceToTempFile(bytes.NewReader(tampered), key, badDir); err == nil || badPath != "" {
		t.Fatalf("expected error on tampered stream, got (%q, %v)", badPath, err)
	}
	entries, err := os.ReadDir(badDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected 0 residual temp files after tamper, got %d", len(entries))
	}
}
