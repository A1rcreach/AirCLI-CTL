package port

import "encoding/binary"

// Sealer seals the CTL service's secret records under its master key
// (AES-256-GCM; adapter/masterkey). Every record is bound to where it is
// stored: the binding is the AEAD's additional data, so a sealed value
// copied to another row, table or purpose does not open. OIDC signing
// keys are bound to (identity_oidc_keys, <kid>, <alg>); TOTP secrets will
// be bound to (identity_accounts, <account>, totp).
type Sealer interface {
	Seal(b Binding, plaintext []byte) ([]byte, error)
	Open(b Binding, sealed []byte) ([]byte, error)
}

// Binding is where a sealed record lives.
type Binding struct {
	Table   string
	Row     string
	Purpose string
}

// AdditionalData is the binding's unambiguous encoding: each part with
// its length in front.
func (b Binding) AdditionalData() []byte {
	var out []byte
	for _, s := range []string{b.Table, b.Row, b.Purpose} {
		out = binary.BigEndian.AppendUint32(out, uint32(len(s)))
		out = append(out, s...)
	}
	return out
}
