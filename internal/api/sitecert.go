package api

import (
	"fmt"
	"regexp"
	"strings"
)

// SiteCertName is a site certificate's name: it names the host agent's
// directory <root>/.airctl/secrets/certs/<name>/ and the gateway's runtime files.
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
		return ErrorText(CodeInvalid, Detail("err.detail.cert.domain_count", "max", fmt.Sprint(CertMaxDomains)), fmt.Sprintf("a certificate names 1..%d domains", CertMaxDomains))
	}
	seen := map[string]bool{}
	for _, d := range ds {
		if len(d) > 253 || !certDomain.MatchString(d) {
			name := strings.ToValidUTF8(d, "?")
			return ErrorText(CodeInvalid, Detail("err.detail.cert.domain_invalid", "domain", name), fmt.Sprintf("invalid domain %q", name))
		}
		if seen[d] {
			return ErrorText(CodeInvalid, Detail("err.detail.cert.domain_twice", "domain", d), fmt.Sprintf("domain %q is listed twice", d))
		}
		seen[d] = true
	}
	return nil
}

// CertKeyImport is the payload of cert.key.import: a PEM private key.
// It is plaintext (Plan.CarriesPlaintext) and redacted before the plan is
// persisted or hashed.
type CertKeyImport struct {
	Key []byte `json:"key,omitempty" audit:"drop"`
}

// CertInstall is the payload of cert.install: the PEM chain, leaf first,
// for the staged imported key or, with Handle, for the key the host agent
// staged for an ACME order (system.cert.keygen's one-time handle).
type CertInstall struct {
	Chain  string `json:"chain"`
	Handle string `json:"handle,omitempty"`
}

// OpSystemCertKeygen makes the key of an ACME order in the host agent (kept in
// memory until cert.install) and returns its certificate request; only
// the control service calls it.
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

// OpSystemCertPlace writes a site certificate's chain and its private
// key, which the host agent keeps sealed and opens itself, to a target under
// the host agent's placement root (placement.root): <target>.crt and
// <target>.key, each written as .tmp, synced and renamed into place. The
// owner (the control service's account, web.delegate_user) and the modes
// (0700 / 0600) are the host agent's, never the caller's. Only the control service calls it.
const OpSystemCertPlace Op = "system.cert.place"

// OpSystemCertPrune removes every placed file under the placement root
// whose target is not kept (and every leftover .tmp). Only the control
// service calls it.
const OpSystemCertPrune Op = "system.cert.prune"

// CertPlaceParams is a placement: the target (<placement root>/<name>,
// no extension), the PEM chain (leaf first) and the reference of the
// sealed key it certifies.
type CertPlaceParams struct {
	Target string       `json:"target"`
	Chain  string       `json:"chain"`
	Key    SealedKeyRef `json:"key"`
}

// SealedKeyRef names a sealed site key: its certificate and the sha256
// (hex) of its PKIX public key. The host agent keeps the current key and the
// one before it (a renewal's rollback).
type SealedKeyRef struct {
	Cert        string `json:"cert"`
	Fingerprint string `json:"fingerprint"`
}

// CertPlaceResult is what was written: the files and the sha256 (hex) of
// the leaf certificate.
type CertPlaceResult struct {
	Chain       string `json:"chain"`
	Key         string `json:"key"`
	Fingerprint string `json:"fingerprint"`
}

// CertPruneParams lists the active generation directories (<target>.gen-<fp[:12]>) to keep.
type CertPruneParams struct {
	Keep []string `json:"keep"`
}

// CertPruneResult lists the files removed.
type CertPruneResult struct {
	Removed []string `json:"removed"`
}

// Site certificate operations (control/app/cert): metadata in ctl.db
// (certs), keys only in the host agent (cert.key.*, cert.install).
const (
	OpCertImport Op = "cert.import"
	OpCertList   Op = "cert.list"
	OpCertShow   Op = "cert.show"
	OpCertDelete Op = "cert.delete"
	// OpCertRenew renews an ACME certificate: the control service's own
	// background request (principal system:cert-renew), never an account's.
	OpCertRenew Op = "cert.renew"
	// OpCertACME orders a certificate from the configured ACME
	// directory (the key is made and kept by the host agent).
	OpCertACME Op = "cert.acme"
)

// SiteCert is a site certificate's public record.
type SiteCert struct {
	Name   string `json:"name"`
	Source string `json:"source"` // import | acme
	// Kind is the leaf's key: ecdsa-p256, ecdsa-p384, ecdsa-p521,
	// rsa-<bits> (rsa-2048, ...), ed25519; unknown when it does not parse.
	Kind        string   `json:"kind"`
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
// plaintext: the op is Sensitive; Document drops the key.
type CertImportParams struct {
	Name  string `json:"name" audit:"keep"`
	Chain string `json:"chain" audit:"keep"`
	Key   []byte `json:"key,omitempty" audit:"drop"`
}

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
