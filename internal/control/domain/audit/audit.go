// Package audit is the CTL service's audit chain: every request gets an
// intent record before anything happens and a result record after;
// each record chains the hash of the one before it.
package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
)

// Genesis is the prev_hash of the first record.
var Genesis = strings.Repeat("0", 64)

// Phases of a request's records.
const (
	Intent = "intent"
	Result = "result"
)

// Record is one audit record. An intent carries what was asked and the
// authorization decision; its result carries the outcome, the error code
// and the daemon's exec_log seq when the request reached the machine.
type Record struct {
	Seq       int64  `json:"seq"`
	TS        int64  `json:"ts"`
	Phase     string `json:"phase"`
	RequestID string `json:"request_id"`
	User      string `json:"user"`
	Via       string `json:"via"`
	Op        string `json:"op"`
	Request   string `json:"request_sha256"`
	Decision  string `json:"decision"` // allow|deny|invalid (intent)
	Rule      string `json:"rule"`
	Reason    string `json:"reason"`
	// ReasonCode, Roles and AuthzRevision say what an intent was decided
	// on: the reason as a fixed word, the role versions held and the
	// authorization revision.
	ReasonCode    string   `json:"reason_code"`
	Roles         []string `json:"roles"`
	AuthzRevision int64    `json:"authz_revision"`
	Outcome       string   `json:"outcome"` // ok|error (result)
	Code          string   `json:"code"`
	ExecSeq       int64    `json:"exec_seq"`
	PrevHash      string   `json:"prev_hash"`
	Hash          string   `json:"-"`
}

// ComputeHash returns sha256(prev_hash || canonical JSON of the record
// without its own hash).
func ComputeHash(r Record) string {
	if len(r.Roles) == 0 {
		r.Roles = nil // no role versions hash alike however they were read
	}
	b, _ := json.Marshal(r)
	sum := sha256.Sum256(append([]byte(r.PrevHash), b...))
	return hex.EncodeToString(sum[:])
}

// Verify checks a chain in seq order; it returns the first bad seq (0 if
// the chain holds) and the head hash.
func Verify(rs []Record) (badSeq int64, head string) {
	prev := Genesis
	for i, r := range rs {
		if r.PrevHash != prev || ComputeHash(r) != r.Hash || (i > 0 && r.Seq != rs[i-1].Seq+1) {
			return r.Seq, prev
		}
		prev = r.Hash
	}
	return 0, prev
}
