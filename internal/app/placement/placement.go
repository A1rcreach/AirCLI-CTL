// Package placement is the host agent's certificate placement: it writes a
// certificate chain and the private key the host agent keeps sealed to an
// immutable content-addressed generation directory (<target>.gen-<fp[:12]>/)
// under one configured root. Both files are staged inside <genDir>.tmp and
// published in a single atomic directory Rename, so a reader can never observe
// a mismatched certificate/key pair.
package placement

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// SealedKeyRef names a private key the host agent keeps sealed: the
// certificate it belongs to and the sha256 (hex) of its PKIX public key.
type SealedKeyRef struct {
	Cert        string
	Fingerprint string
}

// CertMaterial is what is placed: the PEM chain (leaf first) and the
// reference of the sealed key it certifies.
type CertMaterial struct {
	Chain []byte
	Key   SealedKeyRef
}

// Placed is the outcome of a placement.
type Placed struct {
	Dir         string // <target>.gen-<fp[:12]>
	Chain       string // <target>.gen-<fp[:12]>/tls.crt
	Key         string // <target>.gen-<fp[:12]>/tls.key
	Fingerprint string // sha256 (hex) of the leaf certificate's DER
}

// Keys finds the sealed key a reference names (app/plan.SiteCerts).
type Keys interface {
	Sealed(ref SealedKeyRef) ([]byte, error)
}

// Placer places certificates under Root, owned by the account User (its
// uid and primary group, looked up at every placement): directories 0700,
// files 0600.
type Placer struct {
	Root      string
	User      string
	Directory spi.Directory
	Files     spi.Files
	Creds     spi.Creds
	Keys      Keys
}

const (
	fileChain = "tls.crt"
	fileKey   = "tls.key"
	genMarker = ".gen-"
	extTmp    = ".tmp"
	// MaxChain bounds a chain.
	MaxChain = 64 << 10
)

// targetName is the last element of a target: no dot first, no slash.
var (
	targetName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	genDirName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}\.gen-[0-9a-f]{12}$`)
)

// GenDir returns the immutable generation directory path for target and leaf fingerprint.
func GenDir(target, fingerprint string) string {
	if len(fingerprint) > 12 {
		fingerprint = fingerprint[:12]
	}
	return target + genMarker + fingerprint
}

// checkGenDir checks that genDir is <Root>/<name>.gen-<12hex>: absolute,
// normalized, no "..", directly under the root.
func (p *Placer) checkGenDir(genDir string) error {
	if !strings.HasPrefix(genDir, "/") || path.Clean(genDir) != genDir || strings.Contains(genDir, "..") {
		return fault.User(fault.Invalid, "err.detail.cert.placement_target_normalized_absolute_path", map[string]string{"target": fmt.Sprint(genDir)}, "placement generation dir %q: not a normalized absolute path", genDir)
	}
	if path.Dir(genDir) != p.Root || !genDirName.MatchString(path.Base(genDir)) {
		return fault.User(fault.Invalid, "err.detail.cert.placement_target_name_lowercase_letters_digits", map[string]string{"target": fmt.Sprint(genDir), "value": fmt.Sprint(p.Root)}, "placement generation dir %q: must be %s/<name>.gen-<12hex>", genDir, p.Root)
	}
	return nil
}

// checkTarget checks that target is <Root>/<name>: absolute, normalized, no
// "..", directly under the root. Symlinks are refused when the files are
// touched (spi.Files resolves every path without following one).
func (p *Placer) checkTarget(target string) error {
	if !strings.HasPrefix(target, "/") || path.Clean(target) != target || strings.Contains(target, "..") {
		return fault.User(fault.Invalid, "err.detail.cert.placement_target_normalized_absolute_path", map[string]string{"target": fmt.Sprint(target)}, "placement target %q: not a normalized absolute path", target)
	}
	if path.Dir(target) != p.Root || !targetName.MatchString(path.Base(target)) {
		return fault.User(fault.Invalid, "err.detail.cert.placement_target_name_lowercase_letters_digits", map[string]string{"target": fmt.Sprint(target), "value": fmt.Sprint(p.Root)}, "placement target %q: must be %s/<name> ([a-z0-9][a-z0-9_-]{0,63})", target, p.Root)
	}
	return nil
}

// Place writes tls.crt and tls.key into an immutable generation directory
// <target>.gen-<fp[:12]>/ via a single atomic directory Rename.
func (p *Placer) Place(ctx context.Context, target string, m CertMaterial) (Placed, error) {
	if err := p.checkTarget(target); err != nil {
		return Placed{}, err
	}
	leafCert, err := leaf(m.Chain)
	if err != nil {
		return Placed{}, err
	}
	pub, err := x509.MarshalPKIXPublicKey(leafCert.PublicKey)
	if err != nil {
		return Placed{}, fault.User(fault.Invalid, "err.detail.cert.placement", nil, "placement: %v", err)
	}
	if sha256hex.Sum(pub) != m.Key.Fingerprint {
		return Placed{}, fault.User(fault.Invalid, "err.detail.cert.placement_chain_s_leaf_certify_key", map[string]string{"key": fmt.Sprint(m.Key.Fingerprint), "certificate": fmt.Sprint(m.Key.Cert)}, "placement: the chain's leaf does not certify key %s of certificate %s", m.Key.Fingerprint, m.Key.Cert)
	}
	cipher, err := p.Keys.Sealed(m.Key)
	if err != nil {
		return Placed{}, err
	}
	der, err := p.Creds.Open(ctx, cipher)
	if err != nil {
		return Placed{}, fault.User(fault.SafetyCheck, "err.detail.cert.key_certificate_decrypt", map[string]string{"certificate": fmt.Sprint(m.Key.Cert)}, "the key of certificate %s does not decrypt: %v", m.Key.Cert, err)
	}
	defer clear(der)
	if err := matches(der, pub); err != nil {
		return Placed{}, fault.User(fault.Invalid, "err.detail.cert.placement_the_sealed_key_of_certificate", map[string]string{"certificate": fmt.Sprint(m.Key.Cert)}, "placement: the sealed key of certificate %s: %v", m.Key.Cert, err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	defer clear(keyPEM)
	u, err := p.Directory.User(p.User)
	if err != nil {
		return Placed{}, fault.User(fault.SafetyCheck, "err.detail.cert.placement_account", map[string]string{"account": fmt.Sprint(p.User)}, "placement account %s: %v", p.User, err)
	}
	uid, gid := int(u.UID), int(u.GID)
	if err := p.root(uid, gid); err != nil {
		return Placed{}, err
	}

	fp := sha256hex.Sum(leafCert.Raw)
	genDir := GenDir(target, fp)
	out := Placed{
		Dir:         genDir,
		Chain:       path.Join(genDir, fileChain),
		Key:         path.Join(genDir, fileKey),
		Fingerprint: fp,
	}

	// Immutable generation directory: if already present with both files, reuse it.
	if ok, err := p.Files.Exists(genDir); err != nil {
		return Placed{}, err
	} else if ok {
		hasChain, err := p.Files.Exists(out.Chain)
		if err != nil {
			return Placed{}, err
		}
		hasKey, err := p.Files.Exists(out.Key)
		if err != nil {
			return Placed{}, err
		}
		if hasChain && hasKey {
			return out, nil
		}
		if err := p.Files.RemoveTree(genDir); err != nil {
			return Placed{}, err
		}
	}

	tmpDir := genDir + extTmp
	if err := p.Files.RemoveTree(tmpDir); err != nil {
		return Placed{}, err
	}
	if err := p.Files.EnsureDir(tmpDir, 0o700, uid, gid); err != nil {
		return Placed{}, err
	}
	if err := p.Files.CreateExcl(path.Join(tmpDir, fileKey), keyPEM, 0o600, uid, gid); err != nil {
		_ = p.Files.RemoveTree(tmpDir)
		return Placed{}, err
	}
	if err := p.Files.CreateExcl(path.Join(tmpDir, fileChain), m.Chain, 0o600, uid, gid); err != nil {
		_ = p.Files.RemoveTree(tmpDir)
		return Placed{}, err
	}
	if err := p.Files.Rename(tmpDir, genDir); err != nil {
		_ = p.Files.RemoveTree(tmpDir)
		return Placed{}, err
	}
	return out, nil
}

// Prune removes every placed generation directory (and every leftover .tmp)
// under the root not in keep (exact active generation directory paths, e.g.
// Placed.Dir); it returns what it removed.
func (p *Placer) Prune(ctx context.Context, keep []string) ([]string, error) {
	kept := map[string]bool{}
	for _, k := range keep {
		if err := p.checkGenDir(k); err != nil {
			return nil, err
		}
		kept[k] = true
	}
	if ok, err := p.Files.Exists(p.Root); err != nil || !ok {
		return nil, err // nothing placed (the gateway's runtime directory is gone)
	}
	names, err := p.Files.List(p.Root)
	if err != nil {
		return nil, err
	}
	var removed []string
	for _, n := range names {
		f := path.Join(p.Root, n)
		if strings.HasSuffix(n, extTmp) {
			if err := p.Files.RemoveTree(f); err != nil {
				return removed, err
			}
			removed = append(removed, f)
			continue
		}
		if !strings.Contains(n, genMarker) {
			continue
		}
		if kept[f] {
			continue
		}
		if err := p.Files.RemoveTree(f); err != nil {
			return removed, err
		}
		removed = append(removed, f)
	}
	return removed, nil
}

// root makes the root (its parent must exist) and holds it to its owner
// and mode.
func (p *Placer) root(uid, gid int) error {
	ok, err := p.Files.Exists(path.Dir(p.Root))
	if err != nil {
		return err
	}
	if !ok {
		return fault.User(fault.NotFound, "err.detail.cert.placement_root_s_parent_exist", map[string]string{"parent": fmt.Sprint(path.Dir(p.Root))}, "the placement root's parent %s does not exist", path.Dir(p.Root))
	}
	if err := p.Files.EnsureDir(p.Root, 0o700, uid, gid); err != nil {
		return err
	}
	return p.Files.SetOwnerMode(p.Root, 0o700, uid, gid)
}

// leaf parses the first certificate of a PEM chain.
func leaf(chain []byte) (*x509.Certificate, error) {
	if len(chain) > MaxChain {
		return nil, fault.User(fault.Invalid, "err.detail.cert.placement_the_chain_exceeds_bytes", map[string]string{"exceeds": fmt.Sprint(MaxChain)}, "placement: the chain exceeds %d bytes", MaxChain)
	}
	b, _ := pem.Decode(chain)
	if b == nil || b.Type != "CERTIFICATE" {
		return nil, fault.User(fault.Invalid, "err.detail.cert.placement_chain_start_pem_certificate", nil, "placement: the chain must start with a PEM certificate")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, fault.User(fault.Invalid, "err.detail.cert.placement", nil, "placement: %v", err)
	}
	return c, nil
}

// matches checks that a PKCS#8 key is the one of the PKIX public key pub.
func matches(der, pub []byte) error {
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return err
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return fault.User(fault.Invalid, "err.detail.cert.not_a_signing_key", nil, "not a signing key")
	}
	have, err := x509.MarshalPKIXPublicKey(s.Public())
	if err != nil {
		return err
	}
	if string(have) != string(pub) {
		return fault.User(fault.Invalid, "err.detail.cert.key_chain_certifies", nil, "it is not the key the chain certifies")
	}
	return nil
}
