// Package audit defines the tamper-evident audit chain.
package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
)

// Genesis is the prev_hash of the first entry.
var Genesis = strings.Repeat("0", 64)

// Entry is one audit record.
type Entry struct {
	Seq int64 `json:"seq"`
	// Phase is intent (written before the handler runs) or result.
	Phase    string `json:"phase"`
	TS       int64  `json:"ts"`
	UID      uint32 `json:"uid"`
	PID      int32  `json:"pid"`
	User     string `json:"user"`
	Op       string `json:"op"`
	Request  string `json:"request_sha256"`
	Decision string `json:"decision"` // allow|deny|invalid
	Rule     string `json:"rule"`     // policy rule that decided ("" for invalid requests)
	Reason   string `json:"reason"`
	Outcome  string `json:"outcome"` // ok|error
	Code     string `json:"code"`
	OpID     string `json:"op_id"`
	// RequestID is the id the dispatcher generated for the request; the
	// same id is in the journal log and the response.
	RequestID string `json:"request_id"`
	// Delegate is the account that acted for User ("" = direct); Via is
	// the channel the request named ("web").
	Delegate string `json:"delegate"`
	Via      string `json:"via"`
	// Body is the redacted request of a journaled intent (a plan without
	// its secret values) and the reply of its result (the plan's status
	// with its steps); empty for reads.
	Body     string `json:"body"`
	PrevHash string `json:"prev_hash"`
	Hash     string `json:"-"`
}

// ComputeHash returns sha256(prev_hash || canonical JSON of the entry
// without its own hash). PrevHash is part of the JSON as well.
func ComputeHash(e Entry) string {
	b, _ := json.Marshal(e)
	sum := sha256.Sum256(append([]byte(e.PrevHash), b...))
	return hex.EncodeToString(sum[:])
}

// Verify checks a chain in seq order; it returns the first bad seq (0 if ok).
func Verify(entries []Entry) (badSeq int64, head string) {
	prev := Genesis
	for i, e := range entries {
		if e.PrevHash != prev || ComputeHash(e) != e.Hash || (i > 0 && e.Seq != entries[i-1].Seq+1) {
			return e.Seq, prev
		}
		prev = e.Hash
	}
	return 0, prev
}

// Phases of a request's two records.
const (
	Intent = "intent"
	Result = "result"
)
