// Package audit is the control service's audit chain: every request gets an
// intent record before anything happens and a result record after;
// each record chains the hash of the one before it.
package audit

import (
	"encoding/json"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/hashchain"
)

// Phases of a request's records.
const (
	Intent = "intent"
	Result = "result"
)

// Record is one audit record. An intent carries what was asked and the
// authorization decision; its result carries the outcome, the error code
// and the host agent's exec_log seq when the request reached the machine.
type Record struct {
	Seq       int64  `json:"seq"`
	TS        int64  `json:"ts"`
	Phase     string `json:"phase"`
	RequestID string `json:"request_id"`
	Account   string `json:"account"`
	Via       string `json:"via"`
	Op        string `json:"op"`
	// Target is the resource the request was about (policy
	// Resource.Target: "service:web"; "" for none).
	Target  string `json:"target"`
	Request string `json:"request_sha256"`
	// Body is the canonical projection of a sensitive intent ("" when this
	// record has nothing safe to show).
	Body     string `json:"body"`
	Decision string `json:"decision"` // allow|deny|invalid (intent)
	Rule     string `json:"rule"`
	Detail   string `json:"detail"` // the reason in English, with the error message of a failure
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
	return hashchain.Hash(r.PrevHash, b)
}

// Verify checks a chain in seq order; it returns the first bad seq (0 if
// the chain holds) and the head hash.
func Verify(rs []Record) (badSeq int64, head string, ok bool) {
	links := make([]hashchain.Link, len(rs))
	for i, x := range rs {
		links[i] = hashchain.Link{Seq: x.Seq, Prev: x.PrevHash, Hash: x.Hash, Recomputed: ComputeHash(x)}
	}
	return hashchain.Verify(links)
}
