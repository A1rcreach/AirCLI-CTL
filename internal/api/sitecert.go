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

// CertKeyImport is the payload of cert.key.import: a PEM private key.
// It is plaintext (Plan.CarriesPlaintext) and redacted before the plan is
// persisted or hashed.
type CertKeyImport struct {
	Key []byte `json:"key,omitempty"`
}

// CertInstall is the payload of cert.install: the PEM chain, leaf first,
// for the staged imported key or, with Handle, for the key the daemon
// staged for an ACME order (system.cert.keygen's one-time handle).
type CertInstall struct {
	Chain  string `json:"chain"`
	Handle string `json:"handle,omitempty"`
}

// OpSystemCertKeygen makes the key of an ACME order in the daemon (kept in
// memory until cert.install) and returns its certificate request; only
// the CTL service calls it.
const OpSystemCertKeygen Op = "system.cert.keygen"

// CertKeygenParams names the certificate and the request's names.
type CertKeygenParams struct {
	Name    string   `json:"name"`
	Domains []string `json:"domains"`
}

// CertKeygenResult is the PEM certificate request, the one-time handle
// cert.install takes the key with, and the key's public fingerprint.
type CertKeygenResult struct {
	CSR         string `json:"csr"`
	Handle      string `json:"handle"`
	Fingerprint string `json:"fingerprint"`
}

// Site certificate operations (control/app/cert): metadata in ctl.db
// (certs), keys only in the daemon (cert.key.*, cert.install).
const (
	OpCertImport Op = "cert.import"
	OpCertList   Op = "cert.list"
	OpCertShow   Op = "cert.show"
	OpCertDelete Op = "cert.delete"
	// OpCertRenew renews an ACME certificate: the CTL service's own
	// background request (principal system:cert-renew), never an account's.
	OpCertRenew Op = "cert.renew"
	// OpCertACME orders a certificate from the configured ACME
	// directory (the key is made and kept by the daemon).
	OpCertACME Op = "cert.acme"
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

// CertResult is an imported or issued certificate's record.
type CertResult struct {
	OpID string   `json:"op_id"`
	Cert SiteCert `json:"cert"`
}

// CertACMEParams orders a certificate named Name for Domains.
type CertACMEParams struct {
	Name    string   `json:"name"`
	Domains []string `json:"domains"`
}
