package machine

import (
	"crypto/sha256"
	"encoding/hex"
)

// Kind is the type of a machine object the daemon owns.
type Kind string

// The kinds of owned objects (refactor-plan, owned table).
const (
	KindDropIn       Kind = "dropin"
	KindBaseUnit     Kind = "base-unit"
	KindFile         Kind = "file"
	KindCredFile     Kind = "cred-file"
	KindCertFile     Kind = "cert-file"
	KindProxyConfig  Kind = "proxy-config"
	KindSshdFragment Kind = "sshd-fragment"
	KindSSHSegment   Kind = "ssh-segment"
	KindHostUser     Kind = "host-user"
	KindHostGroup    Kind = "host-group"
	KindSudoers      Kind = "sudoers"
)

// Drift is how the machine differs from what the daemon last wrote.
type Drift string

const (
	InSync   Drift = ""         // the object is as written
	Modified Drift = "modified" // someone changed it
	Missing  Drift = "missing"  // someone removed it
)

// Owned is one machine object the daemon wrote: where it is, which
// service it belongs to ("" = none), the digest and content written, and
// the drift found since (with when it was first found, unix seconds).
// Gone marks an object the daemon removed: committing it forgets the row.
type Owned struct {
	Kind    Kind
	Path    string
	Service string
	Digest  string
	Content []byte
	Drift   Drift
	Since   int64
	Gone    bool
}

// Digest is the expected digest of content (sha256, hex).
func Digest(content []byte) string {
	s := sha256.Sum256(content)
	return hex.EncodeToString(s[:])
}

// Secret reports whether objects of kind carry secret material (sealed
// credentials, private keys): the ledger keeps only their digest, never
// their content — neither plaintext nor ciphertext.
func (k Kind) Secret() bool { return k == KindCredFile || k == KindCertFile }

// Wrote is the owned record of content written to path; the content of a
// secret kind is not kept (only its digest).
func Wrote(kind Kind, path, service string, content []byte) Owned {
	o := Owned{Kind: kind, Path: path, Service: service, Digest: Digest(content), Content: content}
	if kind.Secret() {
		o.Content = nil
	}
	return o
}

// Removed is the owned record of an object the daemon removed.
func Removed(kind Kind, path string) Owned { return Owned{Kind: kind, Path: path, Gone: true} }

// Judge compares what the daemon wrote with what is on the machine now
// (exists false: the object is absent).
func Judge(o Owned, actual []byte, exists bool) Drift {
	switch {
	case !exists:
		return Missing
	case Digest(actual) != o.Digest:
		return Modified
	}
	return InSync
}
