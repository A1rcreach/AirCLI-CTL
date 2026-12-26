// Package hashchain is the tamper-evident chain both audit logs use (the
// host agent's exec_log and the control service's authorization audit): each
// record's hash is sha256(prev_hash || canonical JSON of the record), the
// first record's prev_hash is Genesis, and seqs follow without gaps.
package hashchain

import (
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

// Genesis is the prev_hash of the first record.
var Genesis = strings.Repeat("0", 64)

// Hash returns sha256(prev || canonical) in hex.
func Hash(prev string, canonical []byte) string {
	return sha256hex.Sum(append([]byte(prev), canonical...))
}

// Link is one record as the verifier sees it: its seq, the prev_hash and
// hash it carries, and the hash recomputed from its content.
type Link struct {
	Seq        int64
	Prev, Hash string
	Recomputed string
}

// Verifier checks a hash chain incrementally in O(1) memory without loading
// the entire history into RAM. A zero Verifier is ready to use and expects
// the first link to have Seq == 1 and Prev == Genesis.
type Verifier struct {
	head    string
	count   int64
	lastSeq int64
	badSeq  int64
	broken  bool
}

// NewVerifier returns a Verifier positioned at Genesis (seq 0).
func NewVerifier() *Verifier {
	return &Verifier{head: Genesis}
}

// Head returns the last verified hash (Genesis before any valid link).
func (v *Verifier) Head() string {
	if v.head == "" {
		return Genesis
	}
	return v.head
}

// Count returns the number of links inspected so far (including the first
// bad link, if any).
func (v *Verifier) Count() int64 { return v.count }

// LastSeq returns the seq of the last valid link (0 if none).
func (v *Verifier) LastSeq() int64 { return v.lastSeq }

// BadSeq returns the first bad seq encountered, or 0 when the chain holds.
func (v *Verifier) BadSeq() int64 { return v.badSeq }

// OK reports whether every link fed so far is intact. A malformed link whose
// seq is 0 is still a failure: OK is driven by the explicit broken flag, not
// by badSeq being nonzero.
func (v *Verifier) OK() bool { return !v.broken }

// Result returns the first bad seq (the offending link's seq, which may be 0),
// the head hash before it, and whether the chain holds.
func (v *Verifier) Result() (badSeq int64, head string, ok bool) {
	return v.badSeq, v.Head(), !v.broken
}

// Feed verifies one next link in seq order. Once a link fails verification,
// Feed becomes sticky and returns false without advancing state.
func (v *Verifier) Feed(l Link) bool {
	if v.broken {
		return false
	}
	prev := v.Head()
	v.count++
	if l.Seq != v.lastSeq+1 || l.Prev != prev || l.Recomputed != l.Hash {
		v.broken = true
		v.badSeq = l.Seq
		return false
	}
	v.head = l.Hash
	v.lastSeq = l.Seq
	return true
}

// FeedAll verifies links in order, stopping at the first broken link.
func (v *Verifier) FeedAll(links []Link) bool {
	for _, l := range links {
		if !v.Feed(l) {
			return false
		}
	}
	return true
}

// Verify checks links in seq order; it returns the first bad seq, the head
// hash before it, and whether the chain holds. ok is false even when the
// offending link carries seq 0.
func Verify(links []Link) (badSeq int64, head string, ok bool) {
	v := NewVerifier()
	v.FeedAll(links)
	return v.Result()
}
