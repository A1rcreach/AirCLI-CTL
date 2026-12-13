// Package sha256hex is the one place a content digest is spelled: the
// lowercase hex SHA-256 of some bytes (file content, a canonical record, a
// certificate's DER, a request).
package sha256hex

import (
	"crypto/sha256"
	"encoding/hex"
)

// Sum is the hex SHA-256 of b.
func Sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
