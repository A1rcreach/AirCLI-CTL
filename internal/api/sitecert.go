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
