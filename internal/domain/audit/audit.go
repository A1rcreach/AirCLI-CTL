// Package audit defines the tamper-evident audit chain.
package audit

import (
	"encoding/json"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/hashchain"
)

// Entry is one audit record.
type Entry struct {
	Seq int64 `json:"seq"`
	// Phase is intent (written before the handler runs) or result.
	Phase   string `json:"phase"`
	TS      int64  `json:"ts"`
	UID     uint32 `json:"uid"`
	PID     int32  `json:"pid"`
	Account string `json:"account"`
	Op      string `json:"op"`
	// Target is the resource the request was about (access
	// Resource.Target: "service:web"; "" for none).
	Target   string `json:"target"`
	Request  string `json:"request_sha256"`
	Decision string `json:"decision"` // allow|deny|invalid
	Rule     string `json:"rule"`     // policy rule that decided ("" for invalid requests)
	// ReasonCode is the decision's reason as a fixed word (access
	// reason codes, or the control service's for a forwarded request);
	// Detail says it in English, with the error message of a failure.
	ReasonCode string `json:"reason_code"`
	Detail     string `json:"detail"`
	Outcome    string `json:"outcome"` // ok|error
	Code       string `json:"code"`
	OpID       string `json:"op_id"`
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
	return hashchain.Hash(e.PrevHash, b)
}

// Genesis is the prev_hash of the first record in an audit chain.
var Genesis = hashchain.Genesis

// Verify checks a chain in seq order; it returns the first bad seq (0 if ok).
func Verify(entries []Entry) (badSeq int64, head string, ok bool) {
	links := make([]hashchain.Link, len(entries))
	for i, x := range entries {
		links[i] = hashchain.Link{Seq: x.Seq, Prev: x.PrevHash, Hash: x.Hash, Recomputed: ComputeHash(x)}
	}
	return hashchain.Verify(links)
}

// Phases of a request's two records.
const (
	Intent = "intent"
	Result = "result"
)
