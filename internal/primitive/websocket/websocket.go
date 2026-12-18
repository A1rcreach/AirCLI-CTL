// Package websocket is the server-side RFC 6455 transport backed by
// github.com/coder/websocket. It carries UTF-8 text messages only and enforces
// subprotocol, message size limits, and write timeouts.
package websocket

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	cws "github.com/coder/websocket"
)

// Close codes (RFC 6455 7.4.1) a connection sends or reports.
const (
	CloseNormal      = 1000
	CloseProtocol    = 1002
	CloseUnsupported = 1003
	CloseNoStatus    = 1005
	CloseInvalidData = 1007
	ClosePolicy      = 1008
	CloseTooBig      = 1009
)

// Version is the only Sec-WebSocket-Version spoken.
const Version = "13"

// CloseError is why a connection ended: the close code the peer sent (or
// the one this side sent for a violation) and its reason.
type CloseError struct {
	Code   int
	Reason string
}

func (e *CloseError) Error() string { return fmt.Sprintf("websocket closed (%d %s)", e.Code, e.Reason) }

// ErrClosed is a write on a connection this side already closed (or whose
// write timed out).
var ErrClosed = errors.New("websocket: connection closed")

// Conn is the server side of a connection. Read is for one goroutine;
// Write, Ping and Close may be called from any.
type Conn struct {
	ws      *cws.Conn
	limit   int
	timeout time.Duration
	reasons map[int]string

	mu     sync.Mutex
	closed bool
}

// HandshakeError is a request Accept refuses before taking the
// connection: the caller still answers it over HTTP.
type HandshakeError struct{ Reason string }

func (e *HandshakeError) Error() string { return "websocket handshake: " + e.Reason }

// Options of a server connection.
type Options struct {
	// Protocol is the subprotocol spoken; the client must offer it in
	// Sec-WebSocket-Protocol.
	Protocol string
	// Limit bounds a message (a frame and a reassembled message alike).
	Limit int
	// WriteTimeout bounds one write, after which the connection is
	// closed: a peer that stops reading cannot hold the writer.
	WriteTimeout time.Duration
	// Reasons are the close reasons sent for the peer's violations, by
	// close code (a short English text otherwise).
	Reasons map[int]string
}

// Accept upgrades r to a connection. A *HandshakeError leaves w untouched
// but for Sec-WebSocket-Version on a version mismatch.
func Accept(w http.ResponseWriter, r *http.Request, o Options) (*Conn, error) {
	protocol := o.Protocol
	switch {
	case r.Method != http.MethodGet:
		return nil, &HandshakeError{"not a GET"}
	case !hasToken(r.Header, "Connection", "upgrade") || !hasToken(r.Header, "Upgrade", "websocket"):
		return nil, &HandshakeError{"not an upgrade to websocket"}
	case r.Header.Get("Sec-WebSocket-Version") != Version:
		w.Header().Set("Sec-WebSocket-Version", Version)
		return nil, &HandshakeError{"unsupported Sec-WebSocket-Version"}
	case !hasToken(r.Header, "Sec-WebSocket-Protocol", protocol):
		return nil, &HandshakeError{"the subprotocol " + protocol + " was not offered"}
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if k, err := base64.StdEncoding.DecodeString(key); err != nil || len(k) != 16 {
		return nil, &HandshakeError{"bad Sec-WebSocket-Key"}
	}
	ws, err := cws.Accept(w, r, &cws.AcceptOptions{
		Subprotocols:       []string{protocol},
		InsecureSkipVerify: true,
		CompressionMode:    cws.CompressionDisabled,
	})
	if err != nil {
		return nil, err
	}
	if o.Limit > 0 {
		ws.SetReadLimit(int64(o.Limit) + 1)
	}
	return &Conn{ws: ws, limit: o.Limit, timeout: o.WriteTimeout, reasons: o.Reasons}, nil
}

// hasToken reports whether a comma-separated header names token
// (case-insensitively).
func hasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		if slices.ContainsFunc(strings.Split(v, ","), func(t string) bool { return strings.EqualFold(strings.TrimSpace(t), token) }) {
			return true
		}
	}
	return false
}

// Read returns the next text message, answering pings on the way, until ctx
// is canceled or the peer closes. It ends with a *CloseError on peer close or
// protocol violation, or with the connection/context error.
func (c *Conn) Read(ctx context.Context) ([]byte, error) {
	typ, msg, err := c.ws.Read(ctx)
	if err != nil {
		var ce cws.CloseError
		if errors.As(err, &ce) {
			reason := ce.Reason
			if r, ok := c.reasons[int(ce.Code)]; ok && (int(ce.Code) == CloseTooBig && strings.HasPrefix(ce.Reason, "read limited") || int(ce.Code) == CloseProtocol) {
				reason = r
			}
			return nil, &CloseError{Code: int(ce.Code), Reason: reason}
		}
		if strings.Contains(err.Error(), "read limited") {
			return nil, c.violation(CloseTooBig, "message too big")
		}
		return nil, err
	}
	if typ != cws.MessageText {
		return nil, c.violation(CloseUnsupported, "binary messages are not taken")
	}
	if c.limit > 0 && len(msg) > c.limit {
		return nil, c.violation(CloseTooBig, "message too big")
	}
	if !utf8.Valid(msg) {
		return nil, c.violation(CloseInvalidData, "a text message that is not UTF-8")
	}
	return msg, nil
}

// violation closes for a peer's violation and reports it.
func (c *Conn) violation(code int, reason string) error {
	if r, ok := c.reasons[code]; ok {
		reason = r
	}
	_ = c.Close(code, reason)
	return &CloseError{code, reason}
}

func (c *Conn) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

func (c *Conn) writeCtx() (context.Context, context.CancelFunc) {
	if c.timeout > 0 {
		return context.WithTimeout(context.Background(), c.timeout)
	}
	return context.Background(), func() {}
}

// Write sends one text message.
func (c *Conn) Write(msg []byte) error {
	if c.isClosed() {
		return ErrClosed
	}
	ctx, cancel := c.writeCtx()
	defer cancel()
	err := c.ws.Write(ctx, cws.MessageText, msg)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			c.mu.Lock()
			c.closed = true
			c.mu.Unlock()
			_ = c.ws.CloseNow()
			return ErrClosed
		}
		if c.isClosed() {
			return ErrClosed
		}
	}
	return err
}

// Ping sends a ping.
func (c *Conn) Ping() error {
	if c.isClosed() {
		return ErrClosed
	}
	ctx, cancel := c.writeCtx()
	defer cancel()
	return c.ws.Ping(ctx)
}

// Close sends a close frame with code and reason and closes the connection.
// Only the first close counts.
func (c *Conn) Close(code int, reason string) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.mu.Unlock()
	return c.ws.Close(cws.StatusCode(code), reason)
}
