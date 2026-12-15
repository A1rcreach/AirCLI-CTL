package api

import "regexp"

// Link names the TCP links the host agent's link CA keeps a certificate for:
// the control service's (web.channel) and the remote CLI entry's (remote_cli).
const (
	ChannelCTL    = "ctl"
	ChannelRemote = "remote"
)

// Link CA certificates (the host agent's link CA, app/linkca): the CTL
// link's client certificate (link ctl), the remote CLI entry's server
// certificate (link remote) and the remote CLI certificates (link
// remote/<name>; a remote host makes its own key and certificate
// request). Signing and revocation are plans (linkca.issue,
// linkca.revoke) the control service's cert module sends (cert.channel.*,
// cert.remote_cli.*); the host agent answers its link with the record and the
// remote admission check (system.channel.certs, system.remote.verify).
const (
	// OpCertChannelList lists the CTL link's certificates.
	OpCertChannelList Op = "cert.channel.list"
	// OpCertChannelRevoke revokes the CTL link's current certificate and
	// issues the next one in the same step.
	OpCertChannelRevoke Op = "cert.channel.revoke"
	// OpCertRemoteCLIList lists the remote CLI certificates.
	OpCertRemoteCLIList Op = "cert.remote_cli.list"
	// OpCertRemoteCLIIssue signs a remote host's certificate request.
	OpCertRemoteCLIIssue Op = "cert.remote_cli.issue"
	// OpCertRemoteCLIRevoke revokes a remote host's certificate.
	OpCertRemoteCLIRevoke Op = "cert.remote_cli.revoke"
	// OpSystemChannelCerts is the host agent's record of every link CA
	// certificate (the control service's link only).
	OpSystemChannelCerts Op = "system.channel.certs"
	// OpSystemRemoteVerify checks a presented remote CLI certificate
	// (the control service's link only, for every remote request).
	OpSystemRemoteVerify Op = "system.remote.verify"
)

// ChannelRemotePrefix starts the link of a remote CLI certificate.
const ChannelRemotePrefix = "remote/"

// RemoteServerName is the name in the remote CLI entry's server
// certificate: the remote CLI verifies the entry by it, whatever address
// it dials.
const RemoteServerName = "airctl-remote"

// RemoteName is a remote CLI certificate's name (one per remote host or
// person).
var RemoteName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// ChannelCert is one certificate as the link CA records it.
type ChannelCert struct {
	// Channel is ctl, remote or remote/<name> (ChannelRemotePrefix).
	Channel    string `json:"channel"`
	Generation int    `json:"generation"`
	// Serial is lower-case hexadecimal.
	Serial    string `json:"serial"`
	NotAfter  int64  `json:"not_after"`
	RevokedAt int64  `json:"revoked_at,omitempty"`
	// Fingerprint is the SHA-256 of the certificate's DER (hex).
	Fingerprint string `json:"fingerprint"`
	// Certificate is the PEM certificate followed by the CA certificate.
	Certificate string `json:"certificate"`
}

// ChannelCertsResult lists certificates, oldest first.
type ChannelCertsResult struct {
	Certs []ChannelCert `json:"certs"`
}

// CertChannelRevokeParams names the certificate to revoke: Serial must be
// the link's current one (a renewal in between is a conflict). Reason is
// required (1 to 200 characters, no control characters).
type CertChannelRevokeParams struct {
	Channel string `json:"channel"`
	Serial  string `json:"serial"`
	Reason  string `json:"reason"`
}

// CertChannelRevokeResult is the revoked certificate and the one issued in
// its place (never a private key).
type CertChannelRevokeResult struct {
	OpID    string      `json:"op_id"`
	Revoked ChannelCert `json:"revoked"`
	Current ChannelCert `json:"current"`
}

// CertRemoteRevokeParams names a remote CLI certificate to revoke and
// why.
type CertRemoteRevokeParams struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// CertRevoked is the data of cert.channel_revoked, cert.channel_revoke_failed
// and cert.remote_cli_revoked: who revoked which certificate and why; New*
// is the CTL link's certificate issued in its place (cert.channel_revoked
// only), Code the failure (cert.channel_revoke_failed only).
type CertRevoked struct {
	RequestID      string `json:"request_id"`
	OpID           string `json:"op_id,omitempty"`
	By             string `json:"by"`
	Via            string `json:"via,omitempty"`
	Channel        string `json:"channel"`
	Serial         string `json:"serial"`
	Fingerprint    string `json:"fingerprint"`
	Generation     int    `json:"generation"`
	NewSerial      string `json:"new_serial,omitempty"`
	NewFingerprint string `json:"new_fingerprint,omitempty"`
	NewGeneration  int    `json:"new_generation,omitempty"`
	Reason         string `json:"reason"`
	Code           string `json:"code,omitempty"`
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
	OpID string      `json:"op_id"`
	Cert ChannelCert `json:"cert"`
}

// LinkCAIssue is the payload of linkca.issue for a remote/<name> target:
// the PEM certificate request (the ctl target takes no payload).
type LinkCAIssue struct {
	CSR string `json:"csr"`
}
