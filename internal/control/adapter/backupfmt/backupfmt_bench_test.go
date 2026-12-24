package backupfmt

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

func benchACBKService(b *testing.B, size int) {
	codec := &Codec{IDs: ids.Random{Clock: clock.System{}}}
	targetKey := bytes.Repeat([]byte{0x5a}, 32)
	payload := bytes.Repeat([]byte("airctl-acbk-bench-payload-012345"), size/32)
	params := port.ServiceEncodeParams{
		SnapshotID:     "snap-bench",
		PolicyID:       "pol-bench",
		SourceKind:     "service_docker",
		NodeID:         "spoke-bench",
		CreatedAt:      1766534400,
		InstallationID: "inst-bench",
		TargetKey:      targetKey,
	}

	b.Run("Encode", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(payload)))
		var buf bytes.Buffer
		buf.Grow(len(payload) + 64<<10)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			buf.Reset()
			if _, err := codec.EncodeServiceStream(&buf, bytes.NewReader(payload), params); err != nil {
				b.Fatal(err)
			}
		}
	})

	var encoded bytes.Buffer
	if _, err := codec.EncodeServiceStream(&encoded, bytes.NewReader(payload), params); err != nil {
		b.Fatal(err)
	}
	cipherBytes := encoded.Bytes()

	b.Run("Decode", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(payload)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := codec.DecodeServiceStream(bytes.NewReader(cipherBytes), io.Discard, targetKey); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkACBK1MiB(b *testing.B)  { benchACBKService(b, 1<<20) }
func BenchmarkACBK16MiB(b *testing.B) { benchACBKService(b, 16<<20) }

func BenchmarkBIP39MnemonicRoundTrip(b *testing.B) {
	seed := bytes.Repeat([]byte{0x3c}, 32)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m, err := EncodeMnemonic(seed)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := DecodeMnemonic(m); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkArgon2idWrapPassphrase(b *testing.B) {
	codec := &RecoveryCodec{IDs: ids.Random{Clock: clock.System{}}}
	seed := bytes.Repeat([]byte{0x3c}, 32)
	pass := []byte("correct-horse-battery-staple-2026")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := codec.WrapPassphrase(seed, pass); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLargeManifestBatchJSON(b *testing.B) {
	const count = 500
	manifests := make([]port.ACBKManifest, count)
	for i := range count {
		manifests[i] = port.ACBKManifest{
			SnapshotID:         fmt.Sprintf("snap-%06d", i),
			PolicyID:           "pol-prod-main",
			ObjectKey:          fmt.Sprintf("prod/inst-01/pol-prod-main/snap-%06d.acbk", i),
			HeaderSHA256:       "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			PayloadSHA256:      "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			CiphertextSHA256:   "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
			CiphertextBytes:    16<<20 + int64(i)*1024,
			CreatedAt:          1766534400 + int64(i)*60,
			PrevManifestSHA256: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
		}
	}
	raw, err := json.Marshal(manifests)
	if err != nil {
		b.Fatal(err)
	}

	b.Run("Marshal500", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(raw)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := json.Marshal(manifests); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Unmarshal500", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(raw)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			var out []port.ACBKManifest
			if err := json.Unmarshal(raw, &out); err != nil {
				b.Fatal(err)
			}
		}
	})
}
