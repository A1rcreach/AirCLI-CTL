package plan

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"path"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/placement"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// SiteCerts is the machine module of site certificates (refactor-plan
// D-13): the host agent's sealed file is the only source of a site's private
// key. Every step targets the certificate's name; the files follow from
// it under <root>/.airctl/secrets/certs/<name>/ (root, 0700 / 0600):
//
//   - Keygen (the control service's system.cert.keygen, not a plan) makes a
//     P-256 key for an ACME order and keeps it in memory only, returning
//     the certificate request; the key never leaves the host agent and
//     reaches the disk only sealed, when cert.install takes it.
//   - cert.key.import seals a key the control service passes on the unix link
//     (the plan carries plaintext: redacted before anything is persisted)
//     as next.cred and next.pub.
//   - cert.install (expect: the sha256 of the current chain.pem, "" none)
//     checks that the chain's leaf holds the staged key (next.pub) or,
//     with handle, the key Keygen staged in memory under that one-time
//     handle (taken and dropped on first use), makes it the current key
//     (key.cred, key.pub) and writes chain.pem; the key it replaces is
//     kept as the previous one (prev.cred, prev.pub), so a renewal whose
//     load fails can be placed back (Sealed).
//   - cert.remove deletes the certificate's directory. Whether a site
//     still uses it is the control service's to check (in the transaction
//     that deletes its record); the host agent does not know the sites.
//
// Every step backs up the files it changes first, so a failed or crashed
// plan leaves them as they were; only ciphertext digests are recorded.
type SiteCerts struct {
	Creds  spi.Creds
	Files  spi.Files
	Layout layout.Layout
	Clock  clock.Clock
	IDs    ids.IDs

	mu     sync.Mutex
	staged map[string]*stagedKey // Keygen's keys by one-time handle, until installed
}

// StagedKeyTTL is how long a key Keygen made waits for its cert.install
// (longer than an ACME order takes); StagedKeyMax bounds how many wait.
// An expired or evicted key is dropped and its bytes zeroed.
const (
	StagedKeyTTL = time.Hour
	StagedKeyMax = 16
)

// stagedKey is an ACME order's key in memory: PKCS#8 DER (zeroed when
// dropped), its PKIX public key and when it expires.
type stagedKey struct {
	name    string
	der     []byte
	pub     []byte
	made    time.Time
	expires time.Time
}

func (k *stagedKey) drop() { clear(k.der) }

// Files of a certificate's directory.
const (
	certNextKey = "next.cred"
	certNextPub = "next.pub"
	certKey     = "key.cred"
	certPub     = "key.pub"
	certChain   = "chain.pem"
	certPrevKey = "prev.cred"
	certPrevPub = "prev.pub"
	// maxCertFile bounds a file read back from a certificate directory.
	maxCertFile = 1 << 20
)

var certFiles = []string{certNextKey, certNextPub, certKey, certPub, certChain, certPrevKey, certPrevPub}

func (s *SiteCerts) Intents() []api.Intent {
	return []api.Intent{api.IntentCertKeyImport, api.IntentCertInstall, api.IntentCertRemove}
}

func (s *SiteCerts) dir(name string) string { return path.Join(s.Layout.Certs(), name) }

// Check: a valid name; import a supported key, install a chain whose
// first block is a certificate; only install carries an expect.
func (s *SiteCerts) Check(st api.Step) error {
	if !api.SiteCertName.MatchString(st.Target) {
		return fault.User(fault.Invalid, "err.detail.cert.target_name", map[string]string{"intent": string(st.Intent)}, "%s: the target must be a certificate name ([a-z][a-z0-9-]{0,26})", st.Intent)
	}
	if st.Expect != "" && st.Intent != api.IntentCertInstall {
		return fault.User(fault.Invalid, "err.detail.plan.intent_no_expect", map[string]string{"intent": string(st.Intent)}, "%s takes no expect", st.Intent)
	}
	switch st.Intent {
	case api.IntentCertKeyImport:
		var p api.CertKeyImport
		if err := decodeStrict(st.Payload, &p); err != nil {
			return fault.User(fault.Invalid, "err.detail.cert.key_import_malformed", nil, "cert.key.import: payload is malformed")
		}
		defer clear(p.Key)
		k, err := parseSiteKey(p.Key)
		if err != nil {
			return err
		}
		clear(k)
		return nil
	case api.IntentCertInstall:
		var p api.CertInstall
		if err := decodeStrict(st.Payload, &p); err != nil {
			return fault.User(fault.Invalid, "err.detail.plan.payload", nil, "cert.install: %v", err)
		}
		_, err := leafKey(p.Chain)
		return err
	default:
		if len(st.Payload) != 0 {
			return fault.User(fault.Invalid, "err.detail.plan.intent_no_payload", map[string]string{"intent": string(st.Intent)}, "cert.remove takes no payload")
		}
		return nil
	}
}

// Run records the undo, then acts.
func (s *SiteCerts) Run(ctx context.Context, op *journal.Op, st api.Step) ([]machine.Owned, error) {
	name := st.Target
	switch st.Intent {
	case api.IntentCertKeyImport:
		var p api.CertKeyImport
		if err := decodeStrict(st.Payload, &p); err != nil {
			return nil, fault.User(fault.Invalid, "err.detail.cert.key_import_malformed", nil, "cert.key.import: payload is malformed")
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
		return s.seal(ctx, op, name, der, k.(crypto.Signer).Public())
	case api.IntentCertInstall:
		var p api.CertInstall
		if err := decodeStrict(st.Payload, &p); err != nil {
			return nil, err
		}
		if p.Handle != "" {
			return s.installGenerated(ctx, op, name, st.Expect, p.Handle, p.Chain)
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

// seal writes next.cred (the PKCS#8 key sealed with the host key) and
// next.pub.
func (s *SiteCerts) seal(ctx context.Context, op *journal.Op, name string, der []byte, pub crypto.PublicKey) ([]machine.Owned, error) {
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	cipher, err := s.Creds.Encrypt(ctx, der)
	if err != nil {
		return nil, fault.User(fault.ServiceFailed, "err.detail.plan.seal_certificate_key", map[string]string{"certificate": name}, "seal the key of certificate %s: %v", name, err)
	}
	if err := s.backup(ctx, op, name); err != nil {
		return nil, err
	}
	d := s.dir(name)
	if err := s.Files.WriteFile(path.Join(d, certNextKey), cipher, 0o600, 0, 0); err != nil {
		return nil, err
	}
	if err := s.Creds.Check(ctx, cipher); err != nil {
		return nil, fault.User(fault.ServiceFailed, "err.detail.cert.key_certificate_decrypt", map[string]string{"certificate": name}, "the key of certificate %s does not decrypt: %v", name, err)
	}
	if err := s.Files.WriteFile(path.Join(d, certNextPub), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o600, 0, 0); err != nil {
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
		return nil, fault.User(fault.Conflict, "err.detail.plan.certificate_changed_since_plan_made_chain", map[string]string{"certificate": fmt.Sprint(name), "chain": fmt.Sprint(have), "expected": fmt.Sprint(expect)}, "certificate %s changed since the plan was made (chain %q, expected %q)", name, have, expect)
	}
	next, err := s.read(path.Join(d, certNextPub))
	if err != nil {
		return nil, err
	}
	if next == nil {
		return nil, fault.User(fault.NotFound, "err.detail.plan.certificate_staged_key_cert_key_import", map[string]string{"certificate": fmt.Sprint(name)}, "certificate %s has no staged key (cert.key.import first)", name)
	}
	leaf, err := leafKey(chain)
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode(next)
	if b == nil || string(b.Bytes) != string(leaf) {
		return nil, fault.User(fault.Invalid, "err.detail.plan.chain_certificate_certify_staged_key", map[string]string{"certificate": fmt.Sprint(name)}, "the chain of certificate %s does not certify its staged key", name)
	}
	cipher, err := s.read(path.Join(d, certNextKey))
	if err != nil {
		return nil, err
	}
	if err := s.backup(ctx, op, name); err != nil {
		return nil, err
	}
	prev, err := s.keepPrevious(d)
	if err != nil {
		return nil, err
	}
	for _, f := range [][2]string{{certNextKey, certKey}, {certNextPub, certPub}} {
		if err := s.Files.Rename(path.Join(d, f[0]), path.Join(d, f[1])); err != nil {
			return nil, err
		}
	}
	if err := s.Files.WriteFile(path.Join(d, certChain), []byte(chain), 0o600, 0, 0); err != nil {
		return nil, err
	}
	return append([]machine.Owned{
		machine.Removed(machine.KindCredFile, path.Join(d, certNextKey)),
		machine.Wrote(machine.KindCredFile, path.Join(d, certKey), "", cipher),
		machine.Wrote(machine.KindCertFile, path.Join(d, certChain), "", []byte(chain)),
	}, prev...), nil
}

// Keygen makes the key of an ACME order for name and returns its PEM
// certificate request for domains with a one-time handle. The key stays
// in memory only: cert.install with the handle takes it (once); it is
// dropped after StagedKeyTTL, when StagedKeyMax newer keys wait, when a
// newer Keygen for the same name replaces it, or when the host agent restarts
// (the order is then made again).
func (s *SiteCerts) Keygen(name string, domains []string) (api.CertKeygenResult, error) {
	if !api.SiteCertName.MatchString(name) {
		return api.CertKeygenResult{}, fault.User(fault.Invalid, "err.detail.plan.certificate_name", map[string]string{"name": fmt.Sprint(name)}, "certificate name %q", name)
	}
	if err := api.CheckCertDomains(domains); err != nil {
		return api.CertKeygenResult{}, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), nil)
	if err != nil {
		return api.CertKeygenResult{}, err
	}
	csr, err := x509.CreateCertificateRequest(nil, &x509.CertificateRequest{Subject: pkix.Name{CommonName: domains[0]}, DNSNames: domains}, k)
	if err != nil {
		return api.CertKeygenResult{}, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return api.CertKeygenResult{}, err
	}
	pub, err := x509.MarshalPKIXPublicKey(k.Public())
	if err != nil {
		clear(der)
		return api.CertKeygenResult{}, err
	}
	now := s.Clock.Now()
	h := s.IDs.Token()
	s.mu.Lock()
	s.sweep(now)
	if s.staged == nil {
		s.staged = map[string]*stagedKey{}
	}
	for hh, e := range s.staged {
		if e.name == name {
			e.drop()
			delete(s.staged, hh)
		}
	}
	for len(s.staged) >= StagedKeyMax {
		var oldest string
		for hh, e := range s.staged {
			if oldest == "" || e.made.Before(s.staged[oldest].made) {
				oldest = hh
			}
		}
		s.staged[oldest].drop()
		delete(s.staged, oldest)
	}
	s.staged[h] = &stagedKey{name: name, der: der, pub: pub, made: now, expires: now.Add(StagedKeyTTL)}
	s.mu.Unlock()
	return api.CertKeygenResult{CSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})), Handle: h, Fingerprint: sha256hex.Sum(pub)}, nil
}

// Drop discards a staged key (its Keygen could not be journaled).
func (s *SiteCerts) Drop(handle string) {
	s.mu.Lock()
	if e := s.staged[handle]; e != nil {
		e.drop()
		delete(s.staged, handle)
	}
	s.mu.Unlock()
}

// sweep drops the expired staged keys; s.mu is held.
func (s *SiteCerts) sweep(now time.Time) {
	for h, e := range s.staged {
		if !now.Before(e.expires) {
			e.drop()
			delete(s.staged, h)
		}
	}
}

// take removes and returns the key staged under handle for name: one use
// only. A handle unknown (never issued, used, expired, evicted or lost in
// a daemon restart) is NotFound; one staged for another name is refused
// (and dropped all the same).
func (s *SiteCerts) take(name, handle string) (*stagedKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweep(s.Clock.Now())
	e := s.staged[handle]
	if e == nil {
		return nil, fault.User(fault.NotFound, "err.detail.plan.staged_key_certificate_under_handle_used", map[string]string{"certificate": fmt.Sprint(name)}, "no staged key for certificate %s under this handle (used, expired, evicted or lost in a daemon restart: order again)", name)
	}
	delete(s.staged, handle)
	if e.name != name {
		e.drop()
		return nil, fault.User(fault.Invalid, "err.detail.plan.staged_key_handle_certificate", map[string]string{"certificate": fmt.Sprint(e.name), "value": fmt.Sprint(name)}, "the staged key of this handle is for certificate %s, not %s", e.name, name)
	}
	return e, nil
}

// installGenerated seals the key Keygen staged under handle as name's
// current key with the chain that certifies it; a staged imported key is
// dropped. The handle is spent whatever the outcome.
func (s *SiteCerts) installGenerated(ctx context.Context, op *journal.Op, name, expect, handle, chain string) ([]machine.Owned, error) {
	k, err := s.take(name, handle)
	if err != nil {
		return nil, err
	}
	defer k.drop()
	d := s.dir(name)
	cur, err := s.read(path.Join(d, certChain))
	if err != nil {
		return nil, err
	}
	if have := chainDigest(cur); have != expect {
		return nil, fault.User(fault.Conflict, "err.detail.plan.certificate_changed_since_plan_made_chain", map[string]string{"certificate": fmt.Sprint(name), "chain": fmt.Sprint(have), "expected": fmt.Sprint(expect)}, "certificate %s changed since the plan was made (chain %q, expected %q)", name, have, expect)
	}
	leaf, err := leafKey(chain)
	if err != nil {
		return nil, err
	}
	pubDER := k.pub
	if string(pubDER) != string(leaf) {
		return nil, fault.User(fault.Invalid, "err.detail.plan.chain_certificate_certify_staged_key", map[string]string{"certificate": fmt.Sprint(name)}, "the chain of certificate %s does not certify its staged key", name)
	}
	cipher, err := s.Creds.Encrypt(ctx, k.der)
	if err != nil {
		return nil, fault.User(fault.ServiceFailed, "err.detail.plan.seal_certificate_key", map[string]string{"certificate": name}, "seal the key of certificate %s: %v", name, err)
	}
	if err := s.backup(ctx, op, name); err != nil {
		return nil, err
	}
	for _, f := range []string{certNextKey, certNextPub} {
		if err := s.removeIf(path.Join(d, f)); err != nil {
			return nil, err
		}
	}
	prev, err := s.keepPrevious(d)
	if err != nil {
		return nil, err
	}
	if err := s.Files.WriteFile(path.Join(d, certKey), cipher, 0o600, 0, 0); err != nil {
		return nil, err
	}
	if err := s.Creds.Check(ctx, cipher); err != nil {
		return nil, fault.User(fault.ServiceFailed, "err.detail.cert.key_certificate_decrypt", map[string]string{"certificate": name}, "the key of certificate %s does not decrypt: %v", name, err)
	}
	if err := s.Files.WriteFile(path.Join(d, certPub), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o600, 0, 0); err != nil {
		return nil, err
	}
	if err := s.Files.WriteFile(path.Join(d, certChain), []byte(chain), 0o600, 0, 0); err != nil {
		return nil, err
	}
	return append([]machine.Owned{
		machine.Wrote(machine.KindCredFile, path.Join(d, certKey), "", cipher),
		machine.Wrote(machine.KindCertFile, path.Join(d, certChain), "", []byte(chain)),
	}, prev...), nil
}

// keepPrevious makes the current key (key.cred, key.pub) the previous one
// (prev.cred, prev.pub) before it is replaced; without a current key it
// changes nothing. The caller has backed the files up.
func (s *SiteCerts) keepPrevious(d string) ([]machine.Owned, error) {
	cipher, err := s.read(path.Join(d, certKey))
	if err != nil || cipher == nil {
		return nil, err
	}
	for _, f := range [][2]string{{certKey, certPrevKey}, {certPub, certPrevPub}} {
		if err := s.Files.Rename(path.Join(d, f[0]), path.Join(d, f[1])); err != nil {
			return nil, err
		}
	}
	return []machine.Owned{machine.Wrote(machine.KindCredFile, path.Join(d, certPrevKey), "", cipher)}, nil
}

// Sealed returns the sealed key ref names: the current key of the
// certificate or the previous one, whichever public key has the
// fingerprint (placement.Keys).
func (s *SiteCerts) Sealed(ref placement.SealedKeyRef) ([]byte, error) {
	if !api.SiteCertName.MatchString(ref.Cert) {
		return nil, fault.User(fault.Invalid, "err.detail.plan.certificate_name", map[string]string{"name": fmt.Sprint(ref.Cert)}, "certificate name %q", ref.Cert)
	}
	d := s.dir(ref.Cert)
	for _, f := range [][2]string{{certPub, certKey}, {certPrevPub, certPrevKey}} {
		pub, err := s.read(path.Join(d, f[0]))
		if err != nil {
			return nil, err
		}
		b, _ := pem.Decode(pub)
		if b == nil {
			continue
		}
		if sha256hex.Sum(b.Bytes) != ref.Fingerprint {
			continue
		}
		cipher, err := s.read(path.Join(d, f[1]))
		if err != nil {
			return nil, err
		}
		if cipher != nil {
			return cipher, nil
		}
	}
	return nil, fault.User(fault.NotFound, "err.detail.plan.certificate_sealed_key_neither_current_nor", map[string]string{"certificate": fmt.Sprint(ref.Cert), "key": fmt.Sprint(ref.Fingerprint)}, "certificate %s has no sealed key %s (neither current nor previous)", ref.Cert, ref.Fingerprint)
}

// remove deletes the certificate's files and directory.
func (s *SiteCerts) remove(ctx context.Context, op *journal.Op, name string) ([]machine.Owned, error) {
	d := s.dir(name)
	ok, err := s.Files.Exists(d)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fault.User(fault.NotFound, "err.detail.plan.certificate_has_no_files", map[string]string{"certificate": fmt.Sprint(name)}, "certificate %s has no files", name)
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
	return []machine.Owned{machine.Removed(machine.KindCredFile, path.Join(d, certKey)), machine.Removed(machine.KindCredFile, path.Join(d, certPrevKey)),
		machine.Removed(machine.KindCertFile, path.Join(d, certChain))}, nil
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
	return sha256hex.Sum(chain)
}

// leafKey is the PKIX public key of a chain's first certificate.
func leafKey(chain string) ([]byte, error) {
	if len(chain) > api.CertMaxChain {
		return nil, fault.User(fault.Invalid, "err.detail.cert.chain_exceeds_bytes", map[string]string{"exceeds": fmt.Sprint(api.CertMaxChain)}, "cert.install: the chain exceeds %d bytes", api.CertMaxChain)
	}
	b, _ := pem.Decode([]byte(chain))
	if b == nil || b.Type != "CERTIFICATE" {
		return nil, fault.User(fault.Invalid, "err.detail.cert.install_chain_start", nil, "cert.install: the chain must start with a PEM certificate")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, fault.User(fault.Invalid, "err.detail.cert.chain_parse", nil, "cert.install: %v", err)
	}
	return x509.MarshalPKIXPublicKey(c.PublicKey)
}

// parseSiteKey reads a PEM private key (PKCS#8, SEC 1 or PKCS#1) and
// returns it as PKCS#8: ECDSA P-256/P-384, RSA of at least 2048 bits or
// Ed25519 (what the gateway serves).
func parseSiteKey(p []byte) ([]byte, error) {
	if len(p) > api.CertMaxKey {
		return nil, fault.User(fault.Invalid, "err.detail.cert.key_exceeds", map[string]string{"max": fmt.Sprint(api.CertMaxKey)}, "the key exceeds %d bytes", api.CertMaxKey)
	}
	b, _ := pem.Decode(p)
	if b == nil {
		return nil, fault.User(fault.Invalid, "err.detail.cert.key_not_pem", nil, "the key is not PEM")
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
		return nil, fault.User(fault.Invalid, "err.detail.cert.key_pem_block", map[string]string{"type": b.Type}, "unsupported PEM block %q", b.Type)
	}
	if err != nil {
		return nil, fault.User(fault.Invalid, "err.detail.cert.key_parse", nil, "the key does not parse")
	}
	switch v := k.(type) {
	case *ecdsa.PrivateKey:
		if v.Curve != elliptic.P256() && v.Curve != elliptic.P384() {
			return nil, fault.User(fault.Invalid, "err.detail.cert.key_ecdsa", nil, "ECDSA keys must be P-256 or P-384")
		}
	case *rsa.PrivateKey:
		if v.N.BitLen() < 2048 {
			return nil, fault.User(fault.Invalid, "err.detail.cert.key_rsa", nil, "RSA keys must have at least 2048 bits")
		}
	case ed25519.PrivateKey:
	default:
		return nil, fault.User(fault.Invalid, "err.detail.cert.key_type", nil, "unsupported key type")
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
			return fault.User(fault.Invalid, "err.detail.cert.dir_name", map[string]string{"name": d.Name}, "plan.cert.dir: invalid name %q", d.Name)
		}
		for _, p := range []string{s.Layout.Certs(), s.dir(d.Name)} {
			if err := s.Files.EnsureDir(p, 0o700, 0, 0); err != nil {
				return err
			}
		}
		return nil
	})
}
