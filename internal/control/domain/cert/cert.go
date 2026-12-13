// Package cert is the model of a site certificate (refactor-plan D-13):
// the public record the CTL service keeps in ctl.db. The private key is
// never part of it; the daemon seals it (cert.key.*).
package cert

import (
	"crypto/sha256"
	"encoding/hex"
)

// Sources of a certificate.
const (
	SourceImport = "import"
	SourceACME   = "acme"
)

// Cert is a site certificate's record. NotifiedFor is the NotAfter an
// expiry notice was sent for (0 none); RenewAfter is when an automatic
// renewal may be tried again after a failure (0 at once).
type Cert struct {
	Name        string
	Source      string
	Domains     []string
	Issuer      string
	NotBefore   int64
	NotAfter    int64
	Fingerprint string
	Chain       string
	NotifiedFor int64
	RenewAfter  int64
}

// RenewAt is when an ACME certificate is due for renewal: a third of its
// lifetime before it expires.
func (c Cert) RenewAt() int64 { return c.NotAfter - (c.NotAfter-c.NotBefore)/3 }

// Digest is the sha256 of the chain: the expect of the daemon's
// cert.install (its chain.pem holds the same bytes).
func (c Cert) Digest() string {
	if c.Chain == "" {
		return ""
	}
	h := sha256.Sum256([]byte(c.Chain))
	return hex.EncodeToString(h[:])
}
