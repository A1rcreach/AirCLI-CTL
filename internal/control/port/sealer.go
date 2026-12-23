package port

import "encoding/binary"

// Sealer seals the control service's secret records under its master key
// (AES-256-GCM; adapter/masterkey). Every record is bound to where it is
// stored: the binding is the AEAD's additional data, so a sealed value
// copied to another row, table or purpose does not open. OIDC signing
// keys are bound to (sso_oidc_keys, <kid>, <alg>), TOTP secrets
// (bound and pending) to (identity_accounts, <account>, totp).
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

// SealedColumn is a column whose values are sealed with the master key:
// the row's key column and where the binding's purpose comes from (a
// column, or a fixed word).
type SealedColumn struct {
	Table         string
	Key           string
	Column        string
	PurposeColumn string
	Purpose       string
}

// SealedColumns registers every column sealed with the master key. A
// master key rotation reseals exactly these rows; archtest (rule sealed)
// refuses a Binding whose table is not registered here, so a new sealed
// use cannot escape the rotation.
var SealedColumns = []SealedColumn{
	{Table: "identity_accounts", Key: "account", Column: "totp_secret", Purpose: "totp"},
	{Table: "identity_accounts", Key: "account", Column: "totp_pending", Purpose: "totp"},
	{Table: "acme_accounts", Key: "directory", Column: "sealed", Purpose: "acme-account"},
	{Table: "node_platform_keys", Key: "id", Column: "priv_sealed", Purpose: "platform-key"},
	{Table: "node_hub", Key: "id", Column: "node_key_sealed", Purpose: "node-key"},
	{Table: "node_hub", Key: "id", Column: "hub_server_key_sealed", Purpose: "hub-server-key"},
	{Table: "sso_keys", Key: "id", Column: "priv_sealed", Purpose: "sso-ticket-key"},
	{Table: "sso_oidc_keys", Key: "id", Column: "sealed", PurposeColumn: "alg"},
	{Table: "notify_channels", Key: "id", Column: "secret_sealed", Purpose: "notify-channel-secret"},
	{Table: "backup_targets", Key: "id", Column: "secret_sealed", Purpose: "backup-target-secret"},
	{Table: "backup_targets", Key: "id", Column: "target_key_sealed", Purpose: "backup-target-key"},
}

// SealedRecord is one sealed value with its binding and the registered
// column it is stored in.
type SealedRecord struct {
	Binding Binding
	Column  string
	Sealed  []byte
}

// SealedRepo reads and rewrites the sealed records and the identifier of
// the master key they are sealed under (meta master_key_id).
type SealedRepo interface {
	MasterKeyID() (string, error)
	PutMasterKeyID(id string) error
	InstallationID() (string, error)
	PutInstallationID(id string) error
	// SealedRecords lists the rows of every registered sealed column.
	SealedRecords() ([]SealedRecord, error)
	PutSealed(r SealedRecord) error
}
