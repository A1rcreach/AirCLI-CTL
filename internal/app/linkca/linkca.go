// Package linkca is the host agent's link CA, the root of trust of the mutual
// TLS links (D-13): it keeps the CA (the certificate in the clear, the
// private key sealed with systemd-creds and opened only here, archtest
// rule creds-open), issues and revokes the client certificates of the
// links and makes the host agent's server certificate. Admission
// (daemon.MutualTLSAdmission) verifies a client against this CA and its
// revocations; the CA never leaves the host agent.
package linkca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// ServerName is the name in the host agent's server certificate.
const ServerName = api.LinkServerName

// Lifetimes: the CA, an issued client certificate, the host agent's own
// server certificate (made in memory, its key never leaves the host agent;
// renewed Renew before it expires) and the remote CLI entry's server
// certificate. No client checks a server certificate's revocation, so
// the entry's, whose key sits in a file the control service reads, is
// short-lived instead: EntryLifetime, renewed by the hourly check once
// fewer than EntryRenew remain (and at once by a rotation). A leaked
// entry key impersonates the entry for at most EntryLifetime.
const (
	caLifetime     = 10 * 365 * 24 * time.Hour
	clientLifetime = 90 * 24 * time.Hour
	serverLifetime = 30 * 24 * time.Hour
	// Renew is how long before expiry a certificate is renewed.
	Renew = 7 * 24 * time.Hour
	// EntryLifetime and EntryRenew are the remote CLI entry's.
	EntryLifetime = 24 * time.Hour
	EntryRenew    = 12 * time.Hour
)

// Files under the CA directory.
const (
	caCertFile = "ca.pem"
	caKeyFile  = "ca.key.cred"
	issuedFile = "issued.json"
)

// Issued is one certificate the CA issued. Link is the link a link
// client certificate belongs to (api.ChannelCTL), the remote CLI entry's
// server certificate (api.ChannelRemote) or a remote CLI certificate
// ("remote/<name>", api.ChannelRemotePrefix).
type Issued struct {
	Link       string `json:"link"`
	Generation int    `json:"generation"`
	Serial     string `json:"serial"`
	NotAfter   int64  `json:"not_after"`
	RevokedAt  int64  `json:"revoked_at,omitempty"`
	// Cert is the certificate (PEM; public).
	Cert string `json:"cert"`
}

// CA is the link CA.
type CA struct {
	Creds spi.Creds
	Files spi.Files
	Clock clock.Clock
	IDs   ids.IDs // the randomness of serials and signatures
	Dir   string  // root 0700: ca.pem, ca.key.cred, issued.json

	mu sync.Mutex
	// cached is the record as last read and cachedAt the file version it
	// was read from (spi.FileInfo identity): every admission check and
	// every request frame on a link asks Valid, which reads the file only
	// when it was written or replaced (a plan's undo restores it) since.
	cached   []Issued
	cachedAt *spi.FileInfo
	cert     *x509.Certificate
	der      []byte
	key      crypto.Signer
	server   *tls.Certificate
}

// IssuedPath is the record of issued certificates (root 0600), the only
// source of truth: a plan's undo restores the file, the cache follows its
// version.
func (c *CA) IssuedPath() string { return path.Join(c.Dir, issuedFile) }

// sameVersion reports whether two stats are the same version of a file.
func sameVersion(a, b spi.FileInfo) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Size == b.Size && a.MtimeNs == b.MtimeNs
}

// records reads the record (none yet: empty), from the cache while the
// file is the version it was read from; the caller holds mu and gets its
// own copy.
func (c *CA) records() ([]Issued, error) {
	st, err := c.Files.Stat(c.IssuedPath())
	if errors.Is(err, fs.ErrNotExist) {
		c.cachedAt = nil
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if c.cachedAt != nil && sameVersion(*c.cachedAt, st) {
		return slices.Clone(c.cached), nil
	}
	raw, fi, err := c.Files.ReadFile(c.IssuedPath(), 1<<22)
	if errors.Is(err, fs.ErrNotExist) {
		c.cachedAt = nil
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Issued
	if err := jsonstrict.Decode(raw, &out); err != nil {
		return nil, fmt.Errorf("link CA record: %w", err)
	}
	c.cached, c.cachedAt = out, &fi
	return slices.Clone(out), nil
}

// save writes the record atomically; the caller holds mu.
func (c *CA) save(recs []Issued) error {
	raw, err := json.Marshal(recs)
	if err != nil {
		return err
	}
	c.cachedAt = nil
	return c.Files.WriteFile(c.IssuedPath(), raw, 0o600, 0, 0)
}

// Open loads the CA from Dir, creating it on first use.
func (c *CA) Open(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.Files.EnsureDir(c.Dir, 0o700, 0, 0); err != nil {
		return err
	}
	certPEM, _, err := c.Files.ReadFile(path.Join(c.Dir, caCertFile), 1<<16)
	if errors.Is(err, fs.ErrNotExist) {
		return c.create(ctx)
	}
	if err != nil {
		return err
	}
	sealed, _, err := c.Files.ReadFile(path.Join(c.Dir, caKeyFile), 1<<16)
	if err != nil {
		return err
	}
	der, err := c.Creds.Open(ctx, sealed)
	if err != nil {
		return fmt.Errorf("link CA key: %w", err)
	}
	k, err := x509.ParseECPrivateKey(der)
	clear(der)
	if err != nil {
		return fmt.Errorf("link CA key: %w", err)
	}
	b, _ := pem.Decode(certPEM)
	if b == nil {
		return errors.New("link CA certificate: no PEM block")
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return err
	}
	c.cert, c.der, c.key = cert, b.Bytes, k
	_, err = c.records()
	return err
}

func (c *CA) create(ctx context.Context) error {
	k, err := ecdsa.GenerateKey(elliptic.P256(), nil)
	if err != nil {
		return err
	}
	now := c.Clock.Now()
	tmpl := &x509.Certificate{SerialNumber: c.serial(), Subject: pkix.Name{CommonName: "airctl link CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(caLifetime), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(random{c.IDs}, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		return err
	}
	kder, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return err
	}
	sealed, err := c.Creds.Encrypt(ctx, kder)
	clear(kder)
	if err != nil {
		return err
	}
	if err := c.Files.WriteFile(path.Join(c.Dir, caKeyFile), sealed, 0o600, 0, 0); err != nil {
		return err
	}
	if err := c.Files.WriteFile(path.Join(c.Dir, caCertFile), pemBlock("CERTIFICATE", der), 0o644, 0, 0); err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	c.cert, c.der, c.key = cert, der, k
	return nil
}

// serial is a fresh positive 128-bit serial number.
func (c *CA) serial() *big.Int {
	b := c.IDs.Secret(16)
	b[0] &= 0x7f
	n := new(big.Int).SetBytes(b)
	return n.Add(n, big.NewInt(1))
}

// random reads ids.IDs (x509 signing entropy).
type random struct{ ids ids.IDs }

func (r random) Read(p []byte) (int, error) { return copy(p, r.ids.Secret(len(p))), nil }

func pemBlock(kind string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}

// ClientName is the common name of a link's client certificate.
func ClientName(link string) string { return "airctl-link-" + link }

// RemoteName is the common name of a remote CLI certificate.
func RemoteName(name string) string { return "airctl-remote-" + name }

// CAPEM is the CA certificate (PEM).
func (c *CA) CAPEM() string { return string(pemBlock("CERTIFICATE", c.der)) }

// prepareSign creates a certificate for pub under tmpl's subject and usage and
// computes the next issued.json record list without writing issued.json yet.
// The caller holds mu and must commit nextRecs via c.save only after all
// private-key/bundle artifacts are durably written.
func (c *CA) prepareSign(link string, tmpl *x509.Certificate, pub any, life time.Duration) (Issued, []byte, []Issued, error) {
	recs, err := c.records()
	if err != nil {
		return Issued{}, nil, nil, err
	}
	now := c.Clock.Now()
	tmpl.SerialNumber = c.serial()
	tmpl.NotBefore, tmpl.NotAfter = now.Add(-time.Hour), now.Add(life)
	tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	der, err := x509.CreateCertificate(random{c.IDs}, tmpl, c.cert, pub, c.key)
	if err != nil {
		return Issued{}, nil, nil, err
	}
	gen := 1
	for j := range recs {
		if recs[j].Link == link {
			gen = max(gen, recs[j].Generation+1)
			if recs[j].RevokedAt == 0 {
				recs[j].RevokedAt = now.Unix()
			}
		}
	}
	rec := Issued{Link: link, Generation: gen, Serial: tmpl.SerialNumber.Text(16), NotAfter: tmpl.NotAfter.Unix(), Cert: string(pemBlock("CERTIFICATE", der))}
	return rec, der, append(recs, rec), nil
}

// sign signs and immediately persists issued.json (used for remote CSRs whose
// private keys never leave the remote host). The caller holds mu.
func (c *CA) sign(link string, tmpl *x509.Certificate, pub any, life time.Duration) (Issued, []byte, error) {
	rec, der, nextRecs, err := c.prepareSign(link, tmpl, pub, life)
	if err != nil {
		return Issued{}, nil, err
	}
	if err := c.save(nextRecs); err != nil {
		return Issued{}, nil, err
	}
	return rec, der, nil
}

// Issue makes the next certificate of link with a fresh key and revokes
// the ones before it: a client certificate (named ClientName(link)), or
// with server the certificate of a listener named serverName. The bundle
// (certificate, its key, the CA certificate, PEM) is written and fsynced to
// file FIRST; issued.json is atomically replaced only after the bundle write
// succeeds, so a write failure never leaves issued.json pointing at a missing
// private key or revoking the previous valid certificate.
func (c *CA) Issue(link, file string, gid int, server bool, serverName string) (Issued, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k, err := ecdsa.GenerateKey(elliptic.P256(), nil)
	if err != nil {
		return Issued{}, err
	}
	tmpl := &x509.Certificate{Subject: pkix.Name{CommonName: ClientName(link)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	life := clientLifetime
	if server {
		tmpl = &x509.Certificate{Subject: pkix.Name{CommonName: serverName}, DNSNames: []string{serverName}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		life = EntryLifetime
	}
	rec, der, nextRecs, err := c.prepareSign(link, tmpl, &k.PublicKey, life)
	if err != nil {
		return Issued{}, err
	}
	kder, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return Issued{}, err
	}
	bundle := append(append(pemBlock("CERTIFICATE", der), pemBlock("EC PRIVATE KEY", kder)...), pemBlock("CERTIFICATE", c.der)...)
	clear(kder)
	defer clear(bundle)
	var prevBundle []byte
	var prevInfo spi.FileInfo
	hadPrev := false
	if oldBytes, oldInfo, readErr := c.Files.ReadFile(file, 1<<20); readErr == nil {
		prevBundle = oldBytes
		prevInfo = oldInfo
		hadPrev = true
		defer clear(prevBundle)
	} else if !errors.Is(readErr, fs.ErrNotExist) {
		return Issued{}, readErr
	}
	if err := c.Files.WriteFile(file, bundle, 0o640, 0, gid); err != nil {
		return Issued{}, err
	}
	if err := c.save(nextRecs); err != nil {
		// WriteFile may fail after the rename (directory fsync), in which case
		// issued.json already holds nextRecs and the new bundle must stay.
		persisted, checkErr := c.issuedIs(nextRecs)
		if checkErr != nil {
			return Issued{}, errors.Join(err, fmt.Errorf("verify issued record after failed save (bundle %s left unchanged): %w", file, checkErr))
		}
		if persisted {
			return Issued{}, fmt.Errorf("issued record persisted but save did not complete durably (new bundle kept at %s): %w", file, err)
		}
		var compErr error
		if hadPrev {
			compErr = c.Files.WriteFile(file, prevBundle, prevInfo.Mode, int(prevInfo.UID), int(prevInfo.GID))
		} else {
			compErr = c.Files.Remove(file)
		}
		return Issued{}, errors.Join(err, compErr)
	}
	return rec, nil
}

// issuedIs reports whether issued.json on disk holds exactly recs; the caller holds mu.
func (c *CA) issuedIs(recs []Issued) (bool, error) {
	want, err := json.Marshal(recs)
	if err != nil {
		return false, err
	}
	raw, _, err := c.Files.ReadFile(c.IssuedPath(), 1<<22)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return bytes.Equal(raw, want), nil
}

// SignRemote signs a remote host's request as the next certificate of
// remote CLI name and revokes the ones before. The remote key never
// leaves the remote host.
func (c *CA) SignRemote(name, csrPEM string) error {
	_, err := c.signRemote(name, csrPEM)
	return err
}

func (c *CA) signRemote(name, csrPEM string) (Issued, error) {
	req, err := CheckRequest(csrPEM)
	if err != nil {
		return Issued{}, fault.User(fault.Invalid, "err.detail.cert.certificate_request", nil, "certificate request: %v", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, _, err := c.sign(api.ChannelRemotePrefix+name, &x509.Certificate{Subject: pkix.Name{CommonName: RemoteName(name)},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, req.PublicKey, clientLifetime)
	return rec, err
}

// Revoke revokes the current certificate of link (ok false: it had none).
func (c *CA) Revoke(link string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	recs, err := c.records()
	if err != nil {
		return false, err
	}
	done := false
	for j := range recs {
		if recs[j].Link == link && recs[j].RevokedAt == 0 {
			recs[j].RevokedAt, done = c.Clock.Now().Unix(), true
		}
	}
	if !done {
		return false, nil
	}
	return true, c.save(recs)
}

// Records are every issued certificate whose link starts with prefix,
// oldest first.
func (c *CA) Records(prefix string) ([]Issued, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	recs, err := c.records()
	var out []Issued
	for _, r := range recs {
		if strings.HasPrefix(r.Link, prefix) {
			out = append(out, r)
		}
	}
	return out, err
}

// Current is the newest unrevoked certificate of link (ok false: none).
func (c *CA) Current(link string) (Issued, bool) {
	recs, _ := c.Records(link)
	for _, i := range slices.Backward(recs) {
		if i.Link == link && i.RevokedAt == 0 {
			return i, true
		}
	}
	return Issued{}, false
}

// Valid reports whether serial is an unrevoked, unexpired certificate of
// link.
func (c *CA) Valid(link, serial string) bool {
	recs, err := c.Records(link)
	if err != nil {
		return false
	}
	for _, i := range recs {
		if i.Serial == serial {
			return i.Link == link && i.RevokedAt == 0 && c.Clock.Now().Unix() < i.NotAfter
		}
	}
	return false
}

// VerifyRemote checks a presented remote CLI certificate (its chain was
// verified by the TLS handshake): the common name of a remote
// certificate whose serial is current. It returns the remote name.
func (c *CA) VerifyRemote(serial, commonName string) (string, error) {
	name, ok := strings.CutPrefix(commonName, "airctl-remote-")
	if !ok || !api.RemoteName.MatchString(name) || !c.Valid(api.ChannelRemotePrefix+name, serial) {
		return "", fault.User(fault.Denied, "err.detail.cert.remote_certificate_is_not_valid", map[string]string{"certificate": fmt.Sprint(serial), "value": fmt.Sprint(commonName)}, "remote certificate %s (%s) is not valid", serial, commonName)
	}
	return name, nil
}

// serverCert is the host agent's server certificate, made in memory and
// renewed before it expires.
func (c *CA) serverCert() (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.Clock.Now()
	if c.server != nil && c.server.Leaf.NotAfter.Sub(now) > Renew {
		return c.server, nil
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), nil)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{SerialNumber: c.serial(), Subject: pkix.Name{CommonName: ServerName}, DNSNames: []string{ServerName},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(serverLifetime), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(random{c.IDs}, tmpl, c.cert, &k.PublicKey, c.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	c.server = &tls.Certificate{Certificate: [][]byte{der, c.der}, PrivateKey: k, Leaf: leaf}
	return c.server, nil
}

// ServerConfig is the TLS configuration of a link listener admitting
// link's clients: TLS 1.3, a client certificate of this CA required, its
// common name the link's and its serial issued and not revoked.
func (c *CA) ServerConfig(link string) *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(c.cert)
	return &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return c.serverCert() },
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return fault.User(fault.Denied, "err.detail.cert.no_client_certificate", nil, "no client certificate")
			}
			leaf := cs.PeerCertificates[0]
			if leaf.Subject.CommonName != ClientName(link) || !c.Valid(link, leaf.SerialNumber.Text(16)) {
				return fault.User(fault.Denied, "err.detail.cert.client_certificate_valid_link_certificate", map[string]string{"certificate": fmt.Sprint(leaf.SerialNumber.Text(16)), "value": fmt.Sprint(leaf.Subject.CommonName), "valid": fmt.Sprint(link)}, "client certificate %s (%s) is not a valid %s link certificate", leaf.SerialNumber.Text(16), leaf.Subject.CommonName, link)
			}
			return nil
		}}
}

// CurrentSerial is the serial of link's current certificate ("" none).
func (c *CA) CurrentSerial(link string) string {
	cur, _ := c.Current(link)
	return cur.Serial
}

// ChannelCerts are every certificate the CA issued (the CTL link's, the
// remote CLI entry's and the remote CLI certificates), oldest first, each
// with its fingerprint and the CA certificate after it.
func (c *CA) ChannelCerts() ([]api.ChannelCert, error) {
	recs, err := c.Records("")
	out := []api.ChannelCert{}
	for _, r := range recs {
		out = append(out, api.ChannelCert{Channel: r.Link, Generation: r.Generation, Serial: r.Serial, NotAfter: r.NotAfter,
			RevokedAt: r.RevokedAt, Fingerprint: Fingerprint(r.Cert), Certificate: r.Cert + c.CAPEM()})
	}
	return out, err
}

// Fingerprint is the SHA-256 (hex) of a PEM certificate's DER ("" when
// it does not parse).
func Fingerprint(certPEM string) string {
	b, _ := pem.Decode([]byte(certPEM))
	if b == nil {
		return ""
	}
	return sha256hex.Sum(b.Bytes)
}

// CheckRequest parses a remote host's certificate request (PEM): its
// signature must verify and its key must be ECDSA P-256. The request's
// own subject is ignored; the CA names the certificate.
func CheckRequest(csrPEM string) (*x509.CertificateRequest, error) {
	b, rest := pem.Decode([]byte(csrPEM))
	if b == nil || b.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fault.User(fault.Invalid, "err.detail.cert.linkca_csr_pem", nil, "want one PEM CERTIFICATE REQUEST")
	}
	req, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		return nil, err
	}
	if err := req.CheckSignature(); err != nil {
		return nil, err
	}
	if k, ok := req.PublicKey.(*ecdsa.PublicKey); !ok || k.Curve != elliptic.P256() {
		return nil, fault.User(fault.Invalid, "err.detail.cert.linkca_csr_key", nil, "the request's key must be ECDSA P-256")
	}
	return req, nil
}

// CheckRequest checks a remote host's certificate request (CheckRequest)
// for the plan's machine safety floor.
func (c *CA) CheckRequest(csrPEM string) error {
	_, err := CheckRequest(csrPEM)
	return err
}
