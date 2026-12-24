package backupfmt

import (
	"bytes"
	"io"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

func FuzzACBKDecode(f *testing.F) {
	codec := &Codec{IDs: ids.Random{Clock: clock.System{}}}
	key := bytes.Repeat([]byte{0x42}, 32)
	var valid bytes.Buffer
	_, _ = codec.EncodeServiceStream(&valid, bytes.NewReader([]byte("hello-acbk-seed")), port.ServiceEncodeParams{
		SnapshotID:     "snap-1",
		PolicyID:       "pol-1",
		SourceKind:     "service_docker",
		NodeID:         "spoke-1",
		CreatedAt:      1766534400,
		InstallationID: "inst-1",
		TargetKey:      key,
	})

	f.Add(valid.Bytes())
	f.Add([]byte{'A', 'C', 'B', 'K', 0, 1, 0, 0})
	f.Add([]byte{})
	f.Add([]byte("not-an-acbk-stream"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 256<<10 {
			return
		}
		_, _ = codec.DecodeServiceStream(bytes.NewReader(data), io.Discard, key)
		_, _, _, _, _ = codec.VerifyCiphertextStream(bytes.NewReader(data))
	})
}

func FuzzBackupManifestJSON(f *testing.F) {
	codec := &Codec{}
	valid, _, _ := codec.MarshalManifest(port.ACBKManifest{
		SnapshotID:       "snap-1",
		PolicyID:         "pol-1",
		ObjectKey:        "p/inst/pol/snap-1.acbk",
		HeaderSHA256:     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		PayloadSHA256:    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		CiphertextSHA256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
		CiphertextBytes:  1024,
		CreatedAt:        1766534400,
	})
	f.Add(valid)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"snapshot_id":"s","unknown_field":1}`))
	f.Add([]byte(`not-json`))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		_, _ = codec.UnmarshalManifest(data)
		_, _ = codec.UnmarshalTombstone(data)
	})
}
