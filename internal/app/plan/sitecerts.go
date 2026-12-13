package plan

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"path"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// SiteCerts is the machine module of site certificates (refactor-plan
// D-13): the daemon's sealed file is the only source of a site's private
// key. Every step targets the certificate's name; the files follow from
// it under <state>/certs/<name>/ (root, 0700 / 0600):
//
//   - cert.key.generate makes a P-256 key, seals it as next.cred and
//     writes next.pub and the certificate request next.csr; the key
//     never leaves the daemon.
//   - cert.key.import seals a key the CTL service passes on the unix link
//     (the plan carries plaintext: redacted before anything is persisted)
//     as next.cred and next.pub.
//   - cert.install (expect: the sha256 of the current chain.pem, "" none)
//     checks that the chain's leaf holds next.pub's key, makes next the
//     current key (key.cred, key.pub) and writes chain.pem.
//   - cert.remove deletes the certificate's directory.
//
// Every step backs up the files it changes first, so a failed or crashed
// plan leaves them as they were; only ciphertext digests are recorded.
type SiteCerts struct {
	Creds  port.Creds
	Files  port.Files
	Layout layout.Layout
}

// Files of a certificate's directory.
const (
	certNextKey = "next.cred"
	certNextPub = "next.pub"
	certNextCSR = "next.csr"
	certKey     = "key.cred"
	certPub     = "key.pub"
	certChain   = "chain.pem"
	// maxCertFile bounds a file read back from a certificate directory.
	maxCertFile = 1 << 20
)

var certFiles = []string{certNextKey, certNextPub, certNextCSR, certKey, certPub, certChain}

func (s *SiteCerts) Intents() []api.Intent {
	return []api.Intent{api.IntentCertKeyGenerate, api.IntentCertKeyImport, api.IntentCertInstall, api.IntentCertRemove}
}

func (s *SiteCerts) dir(name string) string { return path.Join(s.Layout.Certs(), name) }

// Check: a valid name; generate names valid domains, import a supported
// key, install a chain whose first block is a certificate; only install
// carries an expect.
func (s *SiteCerts) Check(st api.Step) error {
	if !api.SiteCertName.MatchString(st.Target) {
		return fmt.Errorf("%s: the target must be a certificate name ([a-z][a-z0-9-]{0,26})", st.Intent)
	}
	if st.Expect != "" && st.Intent != api.IntentCertInstall {
		return fmt.Errorf("%s takes no expect", st.Intent)
	}
	switch st.Intent {
	case api.IntentCertKeyGenerate:
		var p api.CertKeyGenerate
		if err := decodeStrict(st.Payload, &p); err != nil {
			return fmt.Errorf("cert.key.generate: %w", err)
		}
		return api.CheckCertDomains(p.Domains)
	case api.IntentCertKeyImport:
		var p api.CertKeyImport
		if err := decodeStrict(st.Payload, &p); err != nil {
			return fmt.Errorf("cert.key.import: payload is malformed")
		}
		defer clear(p.Key)
		k, err := parseSiteKey(p.Key)
		if err != nil {
			return fmt.Errorf("cert.key.import: %v", err)
		}
		clear(k)
		return nil
	case api.IntentCertInstall:
		var p api.CertInstall
		if err := decodeStrict(st.Payload, &p); err != nil {
			return fmt.Errorf("cert.install: %w", err)
		}
		_, err := leafKey(p.Chain)
		return err
	default:
		if len(st.Payload) != 0 {
			return fmt.Errorf("cert.remove takes no payload")
		}
		return nil
	}
}

// Run records the undo, then acts.
func (s *SiteCerts) Run(ctx context.Context, op *journal.Op, st api.Step) ([]machine.Owned, error) {
	name := st.Target
	switch st.Intent {
	case api.IntentCertKeyGenerate:
		var p api.CertKeyGenerate
		if err := decodeStrict(st.Payload, &p); err != nil {
			return nil, err
		}
		k, err := ecdsa.GenerateKey(elliptic.P256(), nil)
		if err != nil {
			return nil, err
		}
		csr, err := x509.CreateCertificateRequest(nil, &x509.CertificateRequest{Subject: pkix.Name{CommonName: p.Domains[0]}, DNSNames: p.Domains}, k)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return nil, err
		}
		defer clear(der)
		return s.seal(ctx, op, name, der, k.Public(), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))
	case api.IntentCertKeyImport:
		var p api.CertKeyImport
		if err := decodeStrict(st.Payload, &p); err != nil {
			return nil, fmt.Errorf("cert.key.import: payload is malformed")
		}
		defer clear(p.Key)
		der, err := parseSiteKey(p.Key)
		if err != nil {
			return nil, err
		}
		defer clear(der)
		k, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return nil, err
		}
		return s.seal(ctx, op, name, der, k.(crypto.Signer).Public(), nil)
	case api.IntentCertInstall:
		var p api.CertInstall
		if err := decodeStrict(st.Payload, &p); err != nil {
			return nil, err
		}
		return s.install(ctx, op, name, st.Expect, p.Chain)
	default:
		return s.remove(ctx, op, name)
	}
}

// backup records the undo of every file of the certificate (and of the
// directories it makes) before anything is written.
func (s *SiteCerts) backup(ctx context.Context, op *journal.Op, name string) error {
	var made []string
	for _, d := range []string{s.Layout.Certs(), s.dir(name)} {
		ok, err := s.Files.Exists(d)
		if err != nil {
			return err
		}
		if !ok {
			made = append([]string{d}, made...)
		}
	}
	if len(made) > 0 {
		if err := op.Undo(ctx, journal.RemoveDirs(made)); err != nil {
			return err
		}
	}
	for _, f := range certFiles {
		step, err := op.BackupFile(path.Join(s.dir(name), f))
		if err != nil {
			return err
		}
		if err := op.Undo(ctx, step); err != nil {
			return err
		}
	}
	// undone first: the directory is there again before the files are
	// restored (cert.remove deletes it)
	if err := op.Undo(ctx, journal.NewStep(undoCertDir, certDir{Name: name})); err != nil {
		return err
	}
	for _, d := range []string{s.Layout.Certs(), s.dir(name)} {
		if err := s.Files.EnsureDir(d, 0o700, 0, 0); err != nil {
			return err
		}
	}
	return nil
}

// seal writes next.cred (the PKCS#8 key sealed with the host key),
// next.pub and the request (none: the old one is removed).
func (s *SiteCerts) seal(ctx context.Context, op *journal.Op, name string, der []byte, pub crypto.PublicKey, csr []byte) ([]machine.Owned, error) {
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	cipher, err := s.Creds.Encrypt(ctx, der)
	if err != nil {
		return nil, fmt.Errorf("seal the key of certificate %s: %w", name, err)
	}
	if err := s.backup(ctx, op, name); err != nil {
		return nil, err
	}
	d := s.dir(name)
	if err := s.Files.WriteFile(path.Join(d, certNextKey), cipher, 0o600, 0, 0); err != nil {
		return nil, err
	}
	if err := s.Creds.Check(ctx, cipher); err != nil {
		return nil, fmt.Errorf("the key of certificate %s does not decrypt: %w", name, err)
	}
	if err := s.Files.WriteFile(path.Join(d, certNextPub), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o600, 0, 0); err != nil {
		return nil, err
	}
	csrFile := path.Join(d, certNextCSR)
	if csr == nil {
		if err := s.removeIf(csrFile); err != nil {
			return nil, err
		}
	} else if err := s.Files.WriteFile(csrFile, csr, 0o600, 0, 0); err != nil {
		return nil, err
	}
	return []machine.Owned{machine.Wrote(machine.KindCredFile, path.Join(d, certNextKey), "", cipher)}, nil
}

// install makes the staged key current with the chain that certifies it.
func (s *SiteCerts) install(ctx context.Context, op *journal.Op, name, expect, chain string) ([]machine.Owned, error) {
	d := s.dir(name)
	cur, err := s.read(path.Join(d, certChain))
	if err != nil {
		return nil, err
	}
	if have := chainDigest(cur); have != expect {
		return nil, fault.New(fault.Conflict, "certificate %s changed since the plan was made (chain %q, expected %q)", name, have, expect)
	}
	next, err := s.read(path.Join(d, certNextPub))
	if err != nil {
		return nil, err
	}
	if next == nil {
		return nil, fault.New(fault.NotFound, "certificate %s has no staged key (cert.key.generate or cert.key.import first)", name)
	}
	leaf, err := leafKey(chain)
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode(next)
	if b == nil || string(b.Bytes) != string(leaf) {
		return nil, fault.New(fault.Invalid, "the chain of certificate %s does not certify its staged key", name)
	}
	cipher, err := s.read(path.Join(d, certNextKey))
	if err != nil {
		return nil, err
	}
	if err := s.backup(ctx, op, name); err != nil {
		return nil, err
	}
	for _, f := range [][2]string{{certNextKey, certKey}, {certNextPub, certPub}} {
		if err := s.Files.Rename(path.Join(d, f[0]), path.Join(d, f[1])); err != nil {
			return nil, err
		}
	}
	if err := s.removeIf(path.Join(d, certNextCSR)); err != nil {
		return nil, err
	}
	if err := s.Files.WriteFile(path.Join(d, certChain), []byte(chain), 0o600, 0, 0); err != nil {
		return nil, err
	}
	return []machine.Owned{
		machine.Removed(machine.KindCredFile, path.Join(d, certNextKey)),
		machine.Wrote(machine.KindCredFile, path.Join(d, certKey), "", cipher),
		machine.Wrote(machine.KindCertFile, path.Join(d, certChain), "", []byte(chain)),
	}, nil
}

// remove deletes the certificate's files and directory.
func (s *SiteCerts) remove(ctx context.Context, op *journal.Op, name string) ([]machine.Owned, error) {
	d := s.dir(name)
	ok, err := s.Files.Exists(d)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fault.New(fault.NotFound, "certificate %s has no files", name)
	}
	if err := s.backup(ctx, op, name); err != nil {
		return nil, err
	}
	for _, f := range certFiles {
		if err := s.removeIf(path.Join(d, f)); err != nil {
			return nil, err
		}
	}
	if err := s.Files.RemoveEmptyDir(d); err != nil {
		return nil, err
	}
	return []machine.Owned{machine.Removed(machine.KindCredFile, path.Join(d, certKey)), machine.Removed(machine.KindCertFile, path.Join(d, certChain))}, nil
}

// read returns a file's content, nil when it does not exist.
func (s *SiteCerts) read(p string) ([]byte, error) {
	ok, err := s.Files.Exists(p)
	if err != nil || !ok {
		return nil, err
	}
	b, _, err := s.Files.ReadFile(p, maxCertFile)
	return b, err
}

func (s *SiteCerts) removeIf(p string) error {
	ok, err := s.Files.Exists(p)
	if err != nil || !ok {
		return err
	}
	return s.Files.Remove(p)
}

// chainDigest is the expect of cert.install: the sha256 of chain.pem, ""
// when there is none.
func chainDigest(chain []byte) string {
	if chain == nil {
		return ""
	}
	h := sha256.Sum256(chain)
	return hex.EncodeToString(h[:])
}

// leafKey is the PKIX public key of a chain's first certificate.
func leafKey(chain string) ([]byte, error) {
	if len(chain) > api.CertMaxChain {
		return nil, fmt.Errorf("cert.install: the chain exceeds %d bytes", api.CertMaxChain)
	}
	b, _ := pem.Decode([]byte(chain))
	if b == nil || b.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("cert.install: the chain must start with a PEM certificate")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("cert.install: %v", err)
	}
	return x509.MarshalPKIXPublicKey(c.PublicKey)
}

// parseSiteKey reads a PEM private key (PKCS#8, SEC 1 or PKCS#1) and
// returns it as PKCS#8: ECDSA P-256/P-384, RSA of at least 2048 bits or
// Ed25519 (what Caddy serves).
func parseSiteKey(p []byte) ([]byte, error) {
	if len(p) > api.CertMaxKey {
		return nil, fmt.Errorf("the key exceeds %d bytes", api.CertMaxKey)
	}
	b, _ := pem.Decode(p)
	if b == nil {
		return nil, fmt.Errorf("the key is not PEM")
	}
	defer clear(b.Bytes)
	var k any
	var err error
	switch b.Type {
	case "PRIVATE KEY":
		k, err = x509.ParsePKCS8PrivateKey(b.Bytes)
	case "EC PRIVATE KEY":
		k, err = x509.ParseECPrivateKey(b.Bytes)
	case "RSA PRIVATE KEY":
		k, err = x509.ParsePKCS1PrivateKey(b.Bytes)
	default:
		return nil, fmt.Errorf("unsupported PEM block %q", b.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("the key does not parse")
	}
	switch v := k.(type) {
	case *ecdsa.PrivateKey:
		if v.Curve != elliptic.P256() && v.Curve != elliptic.P384() {
			return nil, fmt.Errorf("ECDSA keys must be P-256 or P-384")
		}
	case *rsa.PrivateKey:
		if v.N.BitLen() < 2048 {
			return nil, fmt.Errorf("RSA keys must have at least 2048 bits")
		}
	case ed25519.PrivateKey:
	default:
		return nil, fmt.Errorf("unsupported key type")
	}
	return x509.MarshalPKCS8PrivateKey(k)
}

// undoCertDir makes a certificate's directory again (certDir).
const undoCertDir = "plan.cert.dir"

type certDir struct {
	Name string `json:"name"`
}

// RegisterCompensators registers the directory's re-creation; the files
// come back through the journal's file steps.
func (s *SiteCerts) RegisterCompensators(j *journal.Journal) {
	journal.Compensate(j, undoCertDir, func(ctx context.Context, d certDir) error {
		if !api.SiteCertName.MatchString(d.Name) {
			return fmt.Errorf("plan.cert.dir: invalid name %q", d.Name)
		}
		for _, p := range []string{s.Layout.Certs(), s.dir(d.Name)} {
			if err := s.Files.EnsureDir(p, 0o700, 0, 0); err != nil {
				return err
			}
		}
		return nil
	})
}
