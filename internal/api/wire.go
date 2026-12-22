// Package api is the contract shared by the airctl client and the airctld
// daemon: framing, request/response envelopes, operation names, typed params
// and error codes. It depends on the standard library only.
package api

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// MaxFrame bounds a single frame (request or response).
const MaxFrame = 4 << 20

// Request is one client call.
type Request struct {
	ID     string          `json:"id"`
	Op     Op              `json:"op"`
	Params json.RawMessage `json:"params"`
	// Token is a delegation token (identity.login) the control service
	// presents for the logged-in user; only the delegate account's
	// connections may send one. Via names the channel ("web"); Confirm is
	// the confirmation of a write on a delegated request ("<tier>:<op>").
	Token   string `json:"token,omitempty"`
	Via     string `json:"via,omitempty"`
	Confirm string `json:"confirm,omitempty"`
	// Contract is the fingerprint of the API contract a web request was
	// built against (internal/contract).
	Contract string `json:"contract,omitempty"`
	// Acting is the account a request forwarded by the control service runs
	// for, with the control service's grant (forward.go).
	Acting *Acting `json:"acting,omitempty"`
	// NodeID routes an operation or session from the Hub to a target node
	// (empty or local Hub node ID runs locally).
	NodeID string `json:"node_id,omitempty"`
}

// Response answers one request. Streaming operations send several responses
// with More=true and finish with More=false.
type Response struct {
	ID     string          `json:"id"`
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *Error          `json:"error,omitempty"`
	More   bool            `json:"more,omitempty"`
	// RequestID is the host agent's id of the request: the same id is in the
	// journal log and the audit record (airctl prints it on errors).
	RequestID string `json:"request_id,omitempty"`
	// AuthzRevision is the control plane's authorization revision the
	// request was decided on; a write answers with one no older than its
	// own change (0 from the host agent itself and on errors).
	AuthzRevision int64 `json:"authz_revision,omitempty"`
}

// Code is a stable machine-readable error code.
type Code string

const (
	CodeInvalid       Code = "AIR-INVALID"
	CodeDenied        Code = "AIR-DENIED"
	CodeNotFound      Code = "AIR-NOT-FOUND"
	CodeConflict      Code = "AIR-CONFLICT"
	CodeSafetyCheck   Code = "AIR-SAFETY-CHECK"
	CodeServiceFailed Code = "AIR-SERVICE-FAILED"
	CodeCommandFailed Code = "AIR-COMMAND-FAILED"
	CodeInternal      Code = "AIR-INTERNAL"
	// CodeUnsupported: the service's runtime cannot do this now (its capabilities say why).
	CodeUnsupported Code = "AIR-UNSUPPORTED"
	// CodeUnavailable: the control service cannot reach the host agent.
	CodeUnavailable Code = "AIR-UNAVAILABLE"
	// CodeInterrupted: the control service stopped while the request ran; the
	// audit result written after its restart says so (the plan it sent,
	// if any, rolled back or never reached the host agent).
	CodeInterrupted Code = "AIR-INTERRUPTED"
	// CodeContract: the web console was built for another API contract
	// than the control service speaks (its fingerprint differs): reload it.
	CodeContract Code = "AIR-CONTRACT"
)

// Codes lists every error code (the message catalog has an err.* text
// for each, see MessageKey).
var Codes = []Code{CodeInvalid, CodeDenied, CodeNotFound, CodeConflict, CodeSafetyCheck, CodeServiceFailed, CodeCommandFailed, CodeInternal, CodeUnsupported, CodeUnavailable, CodeInterrupted, CodeContract}

// MessageKey is the catalog key of the code's user-facing title:
// "err." + the code without its prefix, lower case.
func (c Code) MessageKey() string {
	return "err." + strings.ToLower(strings.TrimPrefix(string(c), string(CodeInvalid[:4])))
}

// ExitCode maps an error code to the CLI exit status.
func (c Code) ExitCode() int {
	switch c {
	case CodeInvalid:
		return 2
	case CodeDenied, CodeSafetyCheck:
		return 3
	case CodeNotFound:
		return 4
	case CodeConflict, CodeContract:
		return 5
	case CodeUnavailable:
		return 6
	default:
		return 1
	}
}

// Error is the structured error carried on the wire and used inside the host agent.
// Text is the user-facing detail (an err.detail.* catalog key). The
// diagnostic English stays in Error() for logs and audit; it is not on
// the wire.
type Error struct {
	Code Code `json:"code"`
	Text Text `json:"text"`
	diag string
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.diag != "" {
		return string(e.Code) + ": " + e.diag
	}
	if e.Text.Key != "" {
		return string(e.Code) + ": " + e.Text.Key
	}
	return string(e.Code)
}

// ErrorText builds an *Error whose user-facing detail is text.
// diagnostic is the English sentence kept in Error() for logs and audit;
// it is not on the wire. An empty diagnostic uses the text key.
func ErrorText(code Code, text Text, diagnostic string) *Error {
	if text.Key == "" {
		text = DetailOf(code)
	}
	if diagnostic == "" {
		diagnostic = text.Key
	}
	return &Error{Code: code, Text: text, diag: diagnostic}
}

// AsError converts any error into an *Error (unknown errors become AIR-INTERNAL).
// It does not change an existing *Error.
func AsError(err error) *Error {
	if err == nil {
		return nil
	}
	var e *Error
	if errors.As(err, &e) {
		if e.Text.Key == "" {
			cp := *e
			cp.Text = DetailOf(e.Code)
			return &cp
		}
		return e
	}
	return &Error{Code: CodeInternal, Text: DetailOf(CodeInternal), diag: err.Error()}
}

// WriteFrame writes one length-prefixed JSON frame.
func WriteFrame(w io.Writer, v any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(body) > MaxFrame {
		return ErrorText(CodeInvalid, Detail("err.detail.host.frame_too_large", "bytes", fmt.Sprintf("%d", len(body))), fmt.Sprintf("frame too large: %d bytes", len(body)))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(body)))
	if _, err := w.Write(append(hdr[:], body...)); err != nil {
		return err
	}
	return nil
}

// ReadFrame reads one frame into raw bytes, enforcing MaxFrame.
func ReadFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > MaxFrame {
		return nil, ErrorText(CodeInvalid, Detail("err.detail.host.frame_too_large", "bytes", fmt.Sprintf("%d", n)), fmt.Sprintf("frame too large: %d bytes", n))
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// DecodeStrict decodes JSON rejecting unknown fields and trailing data.
func DecodeStrict(raw []byte, dst any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return ErrorText(CodeInvalid, Detail("err.detail.host.invalid_params"), fmt.Sprintf("invalid params: %v", err))
	}
	if dec.More() {
		return ErrorText(CodeInvalid, Detail("err.detail.host.invalid_params"), "invalid params: trailing data")
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return ErrorText(CodeInvalid, Detail("err.detail.host.invalid_params"), "invalid params: trailing data")
	}
	return nil
}
