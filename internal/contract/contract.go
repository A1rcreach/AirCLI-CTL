// Package contract holds the API contract tools/apigen generates from the
// code (contract.json, contract.ts, never edited by hand) and its
// fingerprint: the sha256 of contract.json. The fingerprint is a content
// hash, not a version: two builds speak the same API exactly when their
// fingerprints are equal. The web console is built against contract.ts
// and sends its fingerprint with every request; the CTL service refuses
// a request built for another contract.
package contract

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
)

// JSON is contract.json as generated.
//
//go:embed contract.json
var JSON []byte

// Fingerprint is the hex sha256 of JSON.
var Fingerprint = func() string {
	s := sha256.Sum256(JSON)
	return hex.EncodeToString(s[:])
}()
