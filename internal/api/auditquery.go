package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// Audit pages: the default and the largest number of records one page
// holds.
const (
	AuditPageDefault = 100
	AuditPageMax     = 500
)

// AuditQuery filters the records of one audit layer (audit.authz.list:
// the control service's authorization chain; audit.exec.list: the host agent's
// execution chain), newest first, one page at a time. Every filter is
// optional: Kind is the record's phase (intent, result); Account the
// account; Op an operation, or every operation under a prefix ending in
// "."; Outcome an intent's decision (allow, deny, invalid) or a result's
// outcome (ok, error, ...); Target the resource a request was about
// ("service:web", exact); Via the entry (a channel such as web, oidc,
// remote-cli; "web" also matches its named channels "web:<plugin>");
// RequestID one request's records; Since and Until a time range in unix seconds
// (Since included, Until not). Cursor is the opaque next_cursor of the
// previous page, valid only with the same filters.
type AuditQuery struct {
	Kind    string `json:"kind"`
	Account string `json:"account"`
	Op      string `json:"op"`
	Outcome string `json:"outcome"`
	Target  string `json:"target"`
	Via     string `json:"via"`
	// RequestID is a request's id (both its records).
	RequestID string `json:"request_id"`
	Since     int64  `json:"since"`
	Until     int64  `json:"until"`
	Cursor    string `json:"cursor"`
	Limit     int    `json:"limit"`
}

// cursor is what a next_cursor carries: the seq the next page stays
// below and the digest of the filters it belongs to.
type cursor struct {
	Before int64  `json:"b"`
	Filter string `json:"f"`
}

// filterDigest names the filters (not the cursor or the page size).
func (q AuditQuery) filterDigest() string {
	q.Cursor, q.Limit = "", 0
	b, _ := json.Marshal(q)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:8])
}

// Page checks the query and returns the seq the page stays below (0: the
// newest records) and its size.
func (q AuditQuery) Page() (before int64, limit int, err error) {
	switch {
	case q.Kind != "" && q.Kind != "intent" && q.Kind != "result":
		return 0, 0, ErrorText(CodeInvalid, Detail("err.detail.host.audit_kind", "kind", q.Kind), fmt.Sprintf("kind is intent or result, not %q", q.Kind))
	case q.Since < 0 || q.Until < 0 || q.Until != 0 && q.Until <= q.Since:
		return 0, 0, ErrorText(CodeInvalid, Detail("err.detail.host.audit_range"), "the time range is since <= t < until (unix seconds)")
	case q.Limit < 0 || q.Limit > AuditPageMax:
		return 0, 0, ErrorText(CodeInvalid, Detail("err.detail.host.audit_limit", "max", fmt.Sprintf("%d", AuditPageMax)), fmt.Sprintf("limit is 1..%d", AuditPageMax))
	}
	limit = q.Limit
	if limit == 0 {
		limit = AuditPageDefault
	}
	if q.Cursor == "" {
		return 0, limit, nil
	}
	var c cursor
	b, err := base64.RawURLEncoding.DecodeString(q.Cursor)
	if err == nil {
		err = json.Unmarshal(b, &c)
	}
	if err != nil || c.Before <= 0 {
		return 0, 0, ErrorText(CodeInvalid, Detail("err.detail.audit.cursor"), "not a cursor of this audit layer")
	}
	if c.Filter != q.filterDigest() {
		return 0, 0, ErrorText(CodeInvalid, Detail("err.detail.host.audit_cursor_filters"), "the cursor belongs to other filters: start again without it")
	}
	return c.Before, limit, nil
}

// OpPrefix reports whether Op names every operation under a prefix.
func (q AuditQuery) OpPrefix() bool { return strings.HasSuffix(q.Op, ".") }

// Next is the cursor of the page after one whose oldest record is seq.
func (q AuditQuery) Next(seq int64) string {
	b, _ := json.Marshal(cursor{Before: seq, Filter: q.filterDigest()})
	return base64.RawURLEncoding.EncodeToString(b)
}

// AuditAuthzListResult is one page of the authorization audit.
type AuditAuthzListResult struct {
	Records    []DecisionRecord `json:"records"`
	NextCursor string           `json:"next_cursor"`
}

// AuditExecListResult is one page of the execution audit.
type AuditExecListResult struct {
	Records    []AuditRecord `json:"records"`
	NextCursor string        `json:"next_cursor"`
}
