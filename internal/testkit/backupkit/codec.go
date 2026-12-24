package backupkit

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/backupfmt"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

// NewCodec returns the production ACBK codec backed by idGen.
func NewCodec(idGen ids.IDs) port.BackupCodec {
	return &backupfmt.Codec{IDs: idGen}
}

// WriteACBKSnapshot encodes a real ACBK ciphertext container (magic header +
// zstd + XChaCha20-Poly1305 AEAD frames) and its chained manifest into bs,
// returning the persisted Snapshot metadata ready to insert into SQLite.
func WriteACBKSnapshot(
	t testing.TB,
	bs port.BlobStore,
	codec port.BackupCodec,
	idGen ids.IDs,
	polID, tgID, snapID, prevManifestSHA string,
	createdAt int64,
) dbackup.Snapshot {
	t.Helper()
	priv, err := ecdh.X25519().NewPrivateKey(idGen.Secret(32))
	if err != nil {
		t.Fatalf("x25519 key: %v", err)
	}
	pub := priv.PublicKey().Bytes()
	fpSum := sha256.Sum256(pub)
	fp := hex.EncodeToString(fpSum[:])

	var wire bytes.Buffer
	res, err := codec.EncodeHubStream(&wire, bytes.NewReader([]byte("acbk-test-payload-"+snapID)), port.HubEncodeParams{
		SnapshotID:     snapID,
		PolicyID:       polID,
		CreatedAt:      createdAt,
		InstallationID: "inst-test",
		SchemaIdentity: "schema-test",
		RecoveryPub:    pub,
		RecoveryFP:     fp,
		MasterKeyRaw:   idGen.Secret(32),
		MasterKeyID:    "mk-test",
	})
	if err != nil {
		t.Fatalf("EncodeHubStream(%s): %v", snapID, err)
	}

	objKey, manKey, _ := dbackup.ObjectKeys("", "inst-test", polID, snapID, createdAt)
	if _, err := bs.PutStream(context.Background(), objKey, bytes.NewReader(wire.Bytes()), port.PutOptions{}); err != nil {
		t.Fatalf("PutStream(%s): %v", objKey, err)
	}

	man := port.ACBKManifest{
		SnapshotID:         snapID,
		PolicyID:           polID,
		ObjectKey:          objKey,
		HeaderSHA256:       res.HeaderSHA256,
		PayloadSHA256:      res.PayloadSHA256,
		CiphertextSHA256:   res.CiphertextSHA256,
		CiphertextBytes:    res.CiphertextBytes,
		CreatedAt:          createdAt,
		PrevManifestSHA256: prevManifestSHA,
	}
	manBytes, manSHA, err := codec.MarshalManifest(man)
	if err != nil {
		t.Fatalf("MarshalManifest(%s): %v", snapID, err)
	}
	if _, err := bs.PutStream(context.Background(), manKey, bytes.NewReader(manBytes), port.PutOptions{}); err != nil {
		t.Fatalf("PutStream(%s): %v", manKey, err)
	}

	return dbackup.Snapshot{
		ID:                 snapID,
		PolicyID:           polID,
		TargetID:           tgID,
		ObjectKey:          objKey,
		ManifestKey:        manKey,
		ManifestSHA256:     manSHA,
		PrevManifestSHA256: prevManifestSHA,
		CiphertextSHA256:   res.CiphertextSHA256,
		CiphertextBytes:    res.CiphertextBytes,
		EnvelopeKind:       dbackup.EnvelopeRecoveryX25519,
		RecoveryKeyFP:      &fp,
		VerifyState:        dbackup.VerifyUnverified,
		CreatedAt:          createdAt,
	}
}
