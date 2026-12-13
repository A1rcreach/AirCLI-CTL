// Package linkca is the daemon's link CA, the root of trust of the mutual
// TLS links (D-13): it keeps the CA (the certificate in the clear, the
// private key sealed with systemd-creds and opened only here, archtest
// rule creds-open), issues and revokes the client certificates of the
// links and makes the daemon's server certificate. Admission
// (daemon.MutualTLSAdmission) verifies a client against this CA and its
// revocations; the CA never leaves the daemon.
package linkca

import (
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
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// ServerName is the name in the daemon's server certificate.
const ServerName = api.LinkServerName

// Lifetimes: the CA, an issued client certificate, the daemon's server
// certificate (made in memory, renewed before it expires).
const (
	caLifetime     = 10 * 365 * 24 * time.Hour
	clientLifetime = 90 * 24 * time.Hour
	serverLifetime = 30 * 24 * time.Hour
	// Renew is how long before expiry a certificate is renewed.
	Renew = 7 * 24 * time.Hour
)

// Files under the CA directory.
const (
	caCertFile = "ca.pem"
	caKeyFile  = "ca.key.cred"
	issuedFile = "issued.json"
)

// Issued is one client certificate the CA issued.
type Issued struct {
	Link       string `json:"link"`
	Generation int    `json:"generation"`
	Serial     string `json:"serial"`
	NotAfter   int64  `json:"not_after"`
	RevokedAt  int64  `json:"revoked_at,omitempty"`
}

// CA is the link CA.
type CA struct {
	Creds port.Creds
	Files port.Files
	Clock port.Clock
	IDs   port.IDs // the randomness of serials and signatures
	Dir   string   // root 0700: ca.pem, ca.key.cred, issued.json

	mu     sync.Mutex
	cert   *x509.Certificate
	der    []byte
	key    crypto.Signer
	issued []Issued
	server *tls.Certificate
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
	raw, _, err := c.Files.ReadFile(path.Join(c.Dir, issuedFile), 1<<22)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, &c.issued)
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
	c.cert, c.der, c.key, c.issued = cert, der, k, nil
	return nil
}

// serial is a fresh positive 128-bit serial number.
func (c *CA) serial() *big.Int {
	b := c.IDs.Secret(16)
	b[0] &= 0x7f
	n := new(big.Int).SetBytes(b)
	return n.Add(n, big.NewInt(1))
}

// random reads port.IDs (x509 signing entropy).
type random struct{ ids port.IDs }

func (r random) Read(p []byte) (int, error) { return copy(p, r.ids.Secret(len(p))), nil }

func pemBlock(kind string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}

// ClientName is the common name of a link's client certificate.
func ClientName(link string) string { return "airctl-link-" + link }

// Issue makes the next client certificate of link and revokes the ones
// before it. The bundle (certificate, its key, the CA certificate, PEM)
// goes to file, root:gid 0640, in one atomic write: the client re-reads
// it for every connection. The key exists only in that file.
func (c *CA) Issue(link, file string, gid int) (Issued, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k, err := ecdsa.GenerateKey(elliptic.P256(), nil)
	if err != nil {
		return Issued{}, err
	}
	now := c.Clock.Now()
	sn := c.serial()
	tmpl := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: ClientName(link)},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(clientLifetime), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(random{c.IDs}, tmpl, c.cert, &k.PublicKey, c.key)
	if err != nil {
		return Issued{}, err
	}
	kder, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return Issued{}, err
	}
	bundle := append(append(pemBlock("CERTIFICATE", der), pemBlock("EC PRIVATE KEY", kder)...), pemBlock("CERTIFICATE", c.der)...)
	clear(kder)
	gen := 1
	for _, i := range c.issued {
		if i.Link == link && i.Generation >= gen {
			gen = i.Generation + 1
		}
	}
	rec := Issued{Link: link, Generation: gen, Serial: sn.Text(16), NotAfter: tmpl.NotAfter.Unix()}
	next := slices.Clone(c.issued)
	for j := range next {
		if next[j].Link == link && next[j].RevokedAt == 0 {
			next[j].RevokedAt = now.Unix()
		}
	}
	next = append(next, rec)
	raw, err := json.Marshal(next)
	if err != nil {
		return Issued{}, err
	}
	// the record first: a bundle the record does not know is never valid
	if err := c.Files.WriteFile(path.Join(c.Dir, issuedFile), raw, 0o600, 0, 0); err != nil {
		return Issued{}, err
	}
	c.issued = next
	if err := c.Files.WriteFile(file, bundle, 0o640, 0, gid); err != nil {
		return Issued{}, err
	}
	return rec, nil
}

// Current is the newest unrevoked certificate of link (ok false: none).
func (c *CA) Current(link string) (Issued, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, i := range slices.Backward(c.issued) {
		if i.Link == link && i.RevokedAt == 0 {
			return i, true
		}
	}
	return Issued{}, false
}

// valid reports whether serial is an unrevoked certificate of link.
func (c *CA) valid(link, serial string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, i := range c.issued {
		if i.Serial == serial {
			return i.Link == link && i.RevokedAt == 0
		}
	}
	return false
}

// serverCert is the daemon's server certificate, made in memory and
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
				return fault.New(fault.Denied, "no client certificate")
			}
			leaf := cs.PeerCertificates[0]
			if leaf.Subject.CommonName != ClientName(link) || !c.valid(link, leaf.SerialNumber.Text(16)) {
				return fault.New(fault.Denied, "client certificate %s (%s) is not a valid %s link certificate", leaf.SerialNumber.Text(16), leaf.Subject.CommonName, link)
			}
			return nil
		}}
}
