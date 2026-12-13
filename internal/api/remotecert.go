package api

import "regexp"

// Remote CLI certificates (mutual TLS remote CLI entry): a remote host
// makes its own key and certificate request, an administrator has the
// daemon's link CA sign it (a plan: linkca.issue) or revoke it
// (linkca.revoke). The CTL service's cert module owns the cert.remote.*
// operations; the daemon answers its link with the record and the
// admission check (system.remote.*).
const (
	// OpCertRemoteList lists the remote CLI certificates.
	OpCertRemoteList Op = "cert.remote.list"
	// OpCertRemoteIssue signs a remote host's certificate request.
	OpCertRemoteIssue Op = "cert.remote.issue"
	// OpCertRemoteRevoke revokes a remote host's certificate.
	OpCertRemoteRevoke Op = "cert.remote.revoke"
	// OpSystemRemoteCerts is the daemon's record of remote CLI
	// certificates (the CTL service's link only).
	OpSystemRemoteCerts Op = "system.remote.certs"
	// OpSystemRemoteVerify checks a presented remote CLI certificate
	// (the CTL service's link only, for every remote connection).
	OpSystemRemoteVerify Op = "system.remote.verify"
)

// RemoteServerName is the name in the remote CLI entry's server
// certificate: the remote CLI verifies the entry by it, whatever address
// it dials.
const RemoteServerName = "airctl-remote"

// RemoteName is a remote CLI certificate's name (one per remote host or
// person).
var RemoteName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// RemoteCert is one remote CLI certificate as the link CA records it.
type RemoteCert struct {
	Name       string `json:"name"`
	Generation int    `json:"generation"`
	Serial     string `json:"serial"`
	NotAfter   int64  `json:"not_after"`
	RevokedAt  int64  `json:"revoked_at,omitempty"`
	// Certificate is the PEM certificate followed by the CA certificate.
	Certificate string `json:"certificate"`
}

// RemoteCertsResult lists every remote CLI certificate, oldest first.
type RemoteCertsResult struct {
	Certs []RemoteCert `json:"certs"`
}

// RemoteVerifyParams names a presented client certificate.
type RemoteVerifyParams struct {
	Serial     string `json:"serial"`
	CommonName string `json:"common_name"`
}

// RemoteVerifyResult names the remote certificate admitted.
type RemoteVerifyResult struct {
	Name string `json:"name"`
}

// CertRemoteIssueParams is a certificate request to sign (PEM).
type CertRemoteIssueParams struct {
	Name string `json:"name"`
	CSR  string `json:"csr"`
}

// CertRemoteIssueResult is the issued certificate.
type CertRemoteIssueResult struct {
	OpID string     `json:"op_id"`
	Cert RemoteCert `json:"cert"`
}

// LinkCAIssue is the payload of linkca.issue: the PEM certificate request.
type LinkCAIssue struct {
	CSR string `json:"csr"`
}
