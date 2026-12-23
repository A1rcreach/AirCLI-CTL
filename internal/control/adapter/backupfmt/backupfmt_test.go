package backupfmt

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

func TestBIP39WordlistIntegrity(t *testing.T) {
	var sb strings.Builder
	seen := make(map[string]bool, 2048)
	for _, w := range bip39EnglishWords {
		if seen[w] {
			t.Fatalf("duplicate BIP-39 word %q", w)
		}
		seen[w] = true
		sb.WriteString(w)
		sb.WriteByte('\n')
	}
	sum := sha256.Sum256([]byte(sb.String()))
	if got := hex.EncodeToString(sum[:]); got != bip39EnglishSHA256 {
		t.Fatalf("wordlist SHA-256 = %s, want %s", got, bip39EnglishSHA256)
	}
}

func TestRecoveryKeyCarriersAndPassphrase(t *testing.T) {
	rc := &RecoveryCodec{IDs: ids.Random{}}
	seed, pub, fp, err := rc.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if len(pub) != 32 || len(fp) != 16 {
		t.Fatalf("unexpected pub=%d fp=%q", len(pub), fp)
	}

	// 1. airk1 Bech32 (must be 64 chars <= 90 BIP-173 limit).
	b32, err := rc.EncodeBech32(seed)
	if err != nil {
		t.Fatal(err)
	}
	if len(b32) != 64 || !strings.HasPrefix(b32, "airk1") {
		t.Fatalf("unexpected bech32 %q (len=%d)", b32, len(b32))
	}
	gotSeed, err := ParseCarrier(b32, nil)
	if err != nil || !bytes.Equal(gotSeed, seed) {
		t.Fatalf("bech32 roundtrip failed: err=%v", err)
	}

	// 2. 24-word BIP-39 mnemonic.
	mnem, err := rc.EncodeMnemonic(seed)
	if err != nil {
		t.Fatal(err)
	}
	words := strings.Fields(mnem)
	if len(words) != 24 {
		t.Fatalf("want 24 words, got %d", len(words))
	}
	gotSeed, err = ParseCarrier("  "+strings.ToUpper(strings.Join(words, "   "))+" \n", nil)
	if err != nil || !bytes.Equal(gotSeed, seed) {
		t.Fatalf("mnemonic roundtrip failed: err=%v", err)
	}
	// Mutating a word must fail checksum (almost always; swap word 0 to guarantee different index).
	badWords := append([]string(nil), words...)
	if badWords[0] == "abandon" {
		badWords[0] = "ability"
	} else {
		badWords[0] = "abandon"
	}
	if _, err := DecodeMnemonic(strings.Join(badWords, " ")); err == nil {
		t.Fatal("expected checksum error on mutated mnemonic")
	}

	// 3. Argon2id passphrase wrap (airkp1:<base64url>).
	wrapped, err := rc.WrapPassphrase(seed, []byte("correct-horse-battery"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(wrapped, "airkp1:") {
		t.Fatalf("expected airkp1: prefix, got %q", wrapped)
	}
	gotSeed, err = ParseCarrier(wrapped, []byte("correct-horse-battery"))
	if err != nil || !bytes.Equal(gotSeed, seed) {
		t.Fatalf("passphrase roundtrip failed: err=%v", err)
	}
	if _, err := ParseCarrier(wrapped, []byte("wrong-passphrase")); err == nil {
		t.Fatal("expected error for wrong passphrase")
	}

	// 4. DoS parameter upper-bound rejection (m > 1 GiB).
	raw, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(wrapped, "airkp1:"))
	binary.BigEndian.PutUint32(raw[1:5], 2*1024*1024) // 2 GiB
	dosCarrier := "airkp1:" + base64.RawURLEncoding.EncodeToString(raw)
	if _, err := UnwrapPassphrase(dosCarrier, []byte("correct-horse-battery")); err == nil {
		t.Fatal("expected KDF bounds error for 2 GiB memory parameter")
	}
}

func TestACBKHubStreamRoundtripAndTamper(t *testing.T) {
	rc := &RecoveryCodec{IDs: ids.Random{}}
	seed, pub, fp, err := rc.Generate()
	if err != nil {
		t.Fatal(err)
	}
	codec := &Codec{IDs: ids.Random{}}
	masterRaw := ids.Random{}.Secret(32)

	for _, payloadSize := range []int{0, 17, 65536, 200000} {
		payload := bytes.Repeat([]byte("aircreach-backup-data-"), (payloadSize/22)+1)[:payloadSize]
		var wire bytes.Buffer
		encRes, err := codec.EncodeHubStream(&wire, bytes.NewReader(payload), port.HubEncodeParams{
			SnapshotID:     "snap-1",
			PolicyID:       "pol-1",
			CreatedAt:      1700000000,
			InstallationID: "inst-abc",
			SchemaIdentity: "schema-deadbeef",
			AuditAnchor:    port.AuditAnchor{Seq: 42, Hash: "hash-42"},
			RecoveryPub:    pub,
			RecoveryFP:     fp,
			MasterKeyRaw:   masterRaw,
			MasterKeyID:    "mk-1",
		})
		if err != nil {
			t.Fatalf("size %d encode: %v", payloadSize, err)
		}

		// Hub-side ciphertext verification (no private key).
		hdr, hsha, csha, cbytes, err := codec.VerifyCiphertextStream(bytes.NewReader(wire.Bytes()))
		if err != nil {
			t.Fatalf("size %d verify: %v", payloadSize, err)
		}
		if hdr.SnapshotID != "snap-1" || hsha != encRes.HeaderSHA256 || csha != encRes.CiphertextSHA256 || cbytes != encRes.CiphertextBytes {
			t.Fatalf("size %d verify mismatch", payloadSize)
		}

		// Offline decryption with recovery seed.
		var decoded bytes.Buffer
		decRes, err := DecodeHubStream(bytes.NewReader(wire.Bytes()), &decoded, seed)
		if err != nil {
			t.Fatalf("size %d decode: %v", payloadSize, err)
		}
		if !bytes.Equal(decoded.Bytes(), payload) {
			t.Fatalf("size %d payload mismatch", payloadSize)
		}
		if decRes.PayloadSHA256 != encRes.PayloadSHA256 || !bytes.Equal(decRes.MasterKeyRaw, masterRaw) || decRes.MasterKeyID != "mk-1" {
			t.Fatalf("size %d metadata/masterkey mismatch", payloadSize)
		}

		// Tamper last byte must fail decode.
		tampered := append([]byte(nil), wire.Bytes()...)
		tampered[len(tampered)-1] ^= 0xff
		if _, err := DecodeHubStream(bytes.NewReader(tampered), &bytes.Buffer{}, seed); err == nil {
			t.Fatalf("size %d: expected tamper detection", payloadSize)
		}

		// Truncation must fail decode.
		if _, err := DecodeHubStream(bytes.NewReader(wire.Bytes()[:len(wire.Bytes())-1]), &bytes.Buffer{}, seed); err == nil {
			t.Fatalf("size %d: expected truncation detection", payloadSize)
		}

		// Wrong recovery seed must fail decode.
		otherSeed, _, _, _ := rc.Generate()
		if _, err := DecodeHubStream(bytes.NewReader(wire.Bytes()), &bytes.Buffer{}, otherSeed); err == nil {
			t.Fatalf("size %d: expected wrong-key rejection", payloadSize)
		}
	}
}

func TestVerifyCiphertextStreamRejectsHeaderOnlyTruncation(t *testing.T) {
	idGen := ids.Random{}
	rec := &RecoveryCodec{IDs: idGen}
	_, pub, fp, err := rec.Generate()
	if err != nil {
		t.Fatal(err)
	}
	codec := &Codec{IDs: idGen}
	var full bytes.Buffer
	_, err = codec.EncodeHubStream(&full, bytes.NewReader([]byte("hello backup")), port.HubEncodeParams{
		SnapshotID:     "snap-trunc",
		PolicyID:       "pol-1",
		CreatedAt:      1700000000,
		InstallationID: "inst-1",
		SchemaIdentity: "schema-1",
		AuditAnchor:    port.AuditAnchor{Seq: 1, Hash: "abc"},
		RecoveryPub:    pub,
		RecoveryFP:     fp,
		MasterKeyRaw:   bytes.Repeat([]byte{0x42}, 32),
		MasterKeyID:    "mk-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	raw := full.Bytes()
	// Prefix is 5 bytes magic+ver + 4 bytes header len.
	hdrLen := int(binary.BigEndian.Uint32(raw[5:9]))
	headerOnly := raw[:9+hdrLen]
	if _, _, _, _, err := codec.VerifyCiphertextStream(bytes.NewReader(headerOnly)); err == nil {
		t.Fatal("expected VerifyCiphertextStream to reject 0-byte ciphertext after valid header")
	}
	shortCipher := raw[:9+hdrLen+15]
	if _, _, _, _, err := codec.VerifyCiphertextStream(bytes.NewReader(shortCipher)); err == nil {
		t.Fatal("expected VerifyCiphertextStream to reject <16-byte ciphertext after valid header")
	}
}

func TestOpenRecoveryEnvelopeAndManifestRequiredFields(t *testing.T) {
	idGen := ids.Random{}
	rec := &RecoveryCodec{IDs: idGen}
	seed, pub, _, err := rec.Generate()
	if err != nil {
		t.Fatal(err)
	}
	// Missing RecipientFP must be rejected.
	if _, _, _, err := openRecoveryEnvelope(port.ACBKEnvelope{Kind: "recovery_x25519"}, seed, []byte("aad")); err == nil || !strings.Contains(err.Error(), "recipient_fp") {
		t.Fatalf("expected missing recipient_fp error, got %v", err)
	}
	// Missing MasterKeyID inside encrypted envelope must be rejected.
	codec := &Codec{IDs: idGen}
	env, err := codec.sealRecoveryEnvelope(pub, Fingerprint(pub), bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32), "", []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := openRecoveryEnvelope(env, seed, []byte("aad")); err == nil || !strings.Contains(err.Error(), "master_key_id") {
		t.Fatalf("expected missing master_key_id error, got %v", err)
	}
	// Missing PrevManifestSHA256 in manifest must be rejected.
	raw, _, err := MarshalManifest(port.ACBKManifest{
		SnapshotID:       "s1",
		PolicyID:         "p1",
		ObjectKey:        "k1",
		HeaderSHA256:     "h1",
		PayloadSHA256:    "p1",
		CiphertextSHA256: "c1",
		CiphertextBytes:  100,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnmarshalManifest(raw); err == nil {
		t.Fatal("expected UnmarshalManifest to reject empty prev_manifest_sha256")
	}
}
