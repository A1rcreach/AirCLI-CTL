package node

import (
	"strconv"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

// CanonicalUnsigned is the exact byte sequence covered by DesiredEnvelope.Signature.
// Fields are joined with '\n'; intents are included raw (already JSON).
func CanonicalUnsigned(e DesiredEnvelope) []byte {
	var b strings.Builder
	b.WriteString(e.NodeID)
	b.WriteByte('\n')
	b.WriteString(strconv.FormatInt(e.Generation, 10))
	b.WriteByte('\n')
	b.WriteString(strconv.FormatInt(e.IssuedAt, 10))
	b.WriteByte('\n')
	b.WriteString(strconv.FormatInt(e.ExpiresAt, 10))
	b.WriteByte('\n')
	b.WriteString(e.IntentsJSON)
	b.WriteByte('\n')
	return []byte(b.String())
}

// DigestUnsigned is sha256 hex of CanonicalUnsigned (handy in tests and logs).
func DigestUnsigned(e DesiredEnvelope) string {
	return sha256hex.Sum(CanonicalUnsigned(e))
}

// RequireOnline rejects operations that need a live session.
func RequireOnline(n Node) error {
	if n.Status != StatusOnline {
		return fault.User(fault.Invalid, "err.detail.node.must_be_online", map[string]string{"node": n.ID}, "node offline")
	}
	return nil
}
