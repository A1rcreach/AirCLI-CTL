package api

import (
	"fmt"
	"regexp"
	"strings"
)

// SiteCertName is a site certificate's name: it names the daemon's
// directory <state>/certs/<name>/ and the gateway's runtime files.
var SiteCertName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,26}$`)

const (
	// CertMaxChain bounds the PEM chain of cert.install.
	CertMaxChain = 64 << 10
	// CertMaxKey bounds the PEM key of cert.key.import.
	CertMaxKey = 16 << 10
	// CertMaxDomains bounds the names of one certificate.
	CertMaxDomains = 100
)

var certDomain = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)

// CheckCertDomains checks a certificate's names: 1..CertMaxDomains
// distinct lower-case DNS names (a leading wildcard label allowed).
func CheckCertDomains(ds []string) error {
	if len(ds) == 0 || len(ds) > CertMaxDomains {
		return fmt.Errorf("a certificate names 1..%d domains", CertMaxDomains)
	}
	seen := map[string]bool{}
	for _, d := range ds {
		if len(d) > 253 || !certDomain.MatchString(d) {
			return fmt.Errorf("invalid domain %q", strings.ToValidUTF8(d, "?"))
		}
		if seen[d] {
			return fmt.Errorf("domain %q is listed twice", d)
		}
		seen[d] = true
	}
	return nil
}

// CertKeyGenerate is the payload of cert.key.generate: the names of the
// certificate request the daemon makes with the new key.
type CertKeyGenerate struct {
	Domains []string `json:"domains"`
}

// CertKeyImport is the payload of cert.key.import: a PEM private key.
// It is plaintext (Plan.CarriesPlaintext) and redacted before the plan is
// persisted or hashed.
type CertKeyImport struct {
	Key []byte `json:"key,omitempty"`
}

// CertInstall is the payload of cert.install: the PEM chain, leaf first.
type CertInstall struct {
	Chain string `json:"chain"`
}

// Site certificate operations (control/app/cert): metadata in ctl.db
// (certs), keys only in the daemon (cert.key.*, cert.install).
const (
	OpCertImport Op = "cert.import"
	OpCertList   Op = "cert.list"
	OpCertShow   Op = "cert.show"
	OpCertDelete Op = "cert.delete"
)

// SiteCert is a site certificate's public record.
type SiteCert struct {
	Name        string   `json:"name"`
	Source      string   `json:"source"` // import | acme
	Domains     []string `json:"domains"`
	Issuer      string   `json:"issuer"`
	NotBefore   int64    `json:"not_before"`
	NotAfter    int64    `json:"not_after"`
	Fingerprint string   `json:"fingerprint"`     // sha256 of the leaf (hex)
	Chain       string   `json:"chain,omitempty"` // cert.show only
}

// CertListResult lists the site certificates (without their chains).
type CertListResult struct {
	Certs []SiteCert `json:"certs"`
}

// CertImportParams imports a certificate and its private key. The key is
// plaintext: the op is Sensitive and Redacted drops it.
type CertImportParams struct {
	Name  string `json:"name"`
	Chain string `json:"chain"`
	Key   []byte `json:"key,omitempty"`
}

// Redacted drops the private key.
func (p *CertImportParams) Redacted() any { return CertImportParams{Name: p.Name, Chain: p.Chain} }

// CertImportResult is the imported certificate's record.
type CertImportResult struct {
	OpID string   `json:"op_id"`
	Cert SiteCert `json:"cert"`
}
