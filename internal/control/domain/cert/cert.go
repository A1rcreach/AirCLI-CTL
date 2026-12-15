// Package cert is the model of a site certificate (refactor-plan D-13):
// the public record the control service keeps in ctl.db. The private key is
// never part of it; the host agent seals it (cert.key.*).
package cert

import "github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"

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

// Digest is the sha256 of the chain: the expect of the host agent's
// cert.install (its chain.pem holds the same bytes).
func (c Cert) Digest() string {
	if c.Chain == "" {
		return ""
	}
	return sha256hex.Sum([]byte(c.Chain))
}
