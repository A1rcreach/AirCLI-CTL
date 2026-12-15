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

// Verify checks links in seq order; it returns the first bad seq (0 when
// the chain holds) and the head hash before it.
func Verify(links []Link) (badSeq int64, head string) {
	prev := Genesis
	for i, l := range links {
		if l.Prev != prev || l.Recomputed != l.Hash || (i > 0 && l.Seq != links[i-1].Seq+1) {
			return l.Seq, prev
		}
		prev = l.Hash
	}
	return 0, prev
}
