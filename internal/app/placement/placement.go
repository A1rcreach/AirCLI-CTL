// Package placement is the host agent's certificate placement: it writes a
// certificate chain and the private key the host agent keeps sealed to a
// target under one configured root, nothing else. The caller names the
// target and the material (the chain and a reference to the sealed key);
// the root, the owner and the modes come from the host agent's configuration.
// The plaintext key is opened here and written only under the root.
//
// Every file is written as <file>.tmp, synced, renamed into place and the
// directory synced (spi.Files.Rename), so a reader sees the old file or
// the new one, never part of one.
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
	Chain       string // <target>.crt
	Key         string // <target>.key
	Fingerprint string // sha256 (hex) of the leaf certificate's DER
}

// Keys finds the sealed key a reference names (app/plan.SiteCerts).
type Keys interface {
	Sealed(ref SealedKeyRef) ([]byte, error)
}

// Placer places certificates under Root, owned by the account User (its
// uid and primary group, looked up at every placement): the directory
// 0700, the files 0600.
type Placer struct {
	Root      string
	User      string
	Directory spi.Directory
	Files     spi.Files
	Creds     spi.Creds
	Keys      Keys
}

// Extensions of the placed files and of a file being written.
const (
	extChain = ".crt"
	extKey   = ".key"
	extTmp   = ".tmp"
	// MaxChain bounds a chain.
	MaxChain = 64 << 10
)

// targetName is the last element of a target: no dot first, no slash.
var targetName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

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

// Place writes target.crt and target.key from m and returns them.
func (p *Placer) Place(ctx context.Context, target string, m CertMaterial) (Placed, error) {
	if err := p.checkTarget(target); err != nil {
		return Placed{}, err
	}
	leaf, err := leaf(m.Chain)
	if err != nil {
		return Placed{}, err
	}
	pub, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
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
	out := Placed{Chain: target + extChain, Key: target + extKey, Fingerprint: sha256hex.Sum(leaf.Raw)}
	if err := p.write(out.Key, keyPEM, uid, gid); err != nil {
		return Placed{}, err
	}
	if err := p.write(out.Chain, m.Chain, uid, gid); err != nil {
		return Placed{}, err
	}
	return out, nil
}

// Prune removes every placed file (and every leftover .tmp) under the
// root whose target is not in keep; it returns what it removed.
func (p *Placer) Prune(ctx context.Context, keep []string) ([]string, error) {
	kept := map[string]bool{}
	for _, k := range keep {
		if err := p.checkTarget(k); err != nil {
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
		base := strings.TrimSuffix(n, extTmp)
		tmp := base != n
		ext := path.Ext(base)
		if ext != extChain && ext != extKey {
			continue
		}
		if !tmp && kept[path.Join(p.Root, strings.TrimSuffix(base, ext))] {
			continue
		}
		if err := p.Files.Remove(f); err != nil {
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

// write puts data at f: f.tmp written and synced, then renamed over f.
func (p *Placer) write(f string, data []byte, uid, gid int) error {
	tmp := f + extTmp
	if ok, err := p.Files.Exists(tmp); err != nil {
		return err
	} else if ok {
		if err := p.Files.Remove(tmp); err != nil {
			return err
		}
	}
	if err := p.Files.CreateExcl(tmp, data, 0o600, uid, gid); err != nil {
		return err
	}
	if err := p.Files.Rename(tmp, f); err != nil {
		_ = p.Files.Remove(tmp)
		return err
	}
	return nil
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
