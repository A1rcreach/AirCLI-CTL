// Package websocket is RFC 6455 over a hijacked HTTP/1.1 connection: the
// frame codec (both directions: a client masks what it sends, a server
// never does) and the server side of a connection (Accept, Conn). It
// carries text messages only; extensions are not negotiated.
package websocket

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Opcodes (RFC 6455 5.2).
const (
	OpContinuation byte = 0x0
	OpText         byte = 0x1
	OpBinary       byte = 0x2
	OpClose        byte = 0x8
	OpPing         byte = 0x9
	OpPong         byte = 0xA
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

// acceptGUID is the fixed string Sec-WebSocket-Accept hashes in.
const acceptGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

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

// AcceptKey is the Sec-WebSocket-Accept answering a Sec-WebSocket-Key.
func AcceptKey(key string) string {
	h := sha1.Sum([]byte(key + acceptGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

// Frame is one frame off the wire.
type Frame struct {
	Fin     bool
	Op      byte
	Payload []byte
}

// ReadFrame reads one frame of at most limit payload bytes. masked says
// what the reader expects: a server reads masked frames (and unmasks
// them), a client unmasked ones. A violation is a *CloseError with the
// code to close with.
func ReadFrame(r io.Reader, limit int, masked bool) (Frame, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return Frame{}, err
	}
	f := Frame{Fin: h[0]&0x80 != 0, Op: h[0] & 0x0f}
	if h[0]&0x70 != 0 {
		return f, &CloseError{CloseProtocol, "reserved bits set"}
	}
	switch f.Op {
	case OpContinuation, OpText, OpBinary, OpClose, OpPing, OpPong:
	default:
		return f, &CloseError{CloseProtocol, "unknown opcode"}
	}
	if (h[1]&0x80 != 0) != masked {
		return f, &CloseError{CloseProtocol, "masking"}
	}
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return f, err
		}
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return f, err
		}
		n = binary.BigEndian.Uint64(b[:])
		if n>>63 != 0 {
			return f, &CloseError{CloseProtocol, "length"}
		}
	}
	if f.Op >= OpClose && (!f.Fin || n > 125) {
		return f, &CloseError{CloseProtocol, "control frame"}
	}
	if n > uint64(limit) {
		return f, &CloseError{CloseTooBig, "frame too big"}
	}
	var key [4]byte
	if masked {
		if _, err := io.ReadFull(r, key[:]); err != nil {
			return f, err
		}
	}
	f.Payload = make([]byte, n)
	if _, err := io.ReadFull(r, f.Payload); err != nil {
		return f, err
	}
	if masked {
		for i := range f.Payload {
			f.Payload[i] ^= key[i%4]
		}
	}
	return f, nil
}

// WriteFrame writes one final frame in a single write; with mask (a
// client's key) the payload goes masked.
func WriteFrame(w io.Writer, op byte, payload []byte, mask *[4]byte) error {
	b := make([]byte, 0, 14+len(payload))
	b = append(b, 0x80|op)
	m := byte(0)
	if mask != nil {
		m = 0x80
	}
	switch n := len(payload); {
	case n <= 125:
		b = append(b, m|byte(n))
	case n <= 0xffff:
		b = append(b, m|126)
		b = binary.BigEndian.AppendUint16(b, uint16(n))
	default:
		b = append(b, m|127)
		b = binary.BigEndian.AppendUint64(b, uint64(n))
	}
	if mask == nil {
		b = append(b, payload...)
	} else {
		b = append(b, mask[:]...)
		for i, c := range payload {
			b = append(b, c^mask[i%4])
		}
	}
	_, err := w.Write(b)
	return err
}

// ClosePayload is a close frame's body: the code and a reason of at most
// 123 bytes.
func ClosePayload(code int, reason string) []byte {
	if len(reason) > 123 {
		reason = reason[:123]
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(code)), reason...)
}

// ParseClose reads a close frame's body (CloseNoStatus when it has none).
func ParseClose(p []byte) (int, string) {
	if len(p) < 2 {
		return CloseNoStatus, ""
	}
	return int(binary.BigEndian.Uint16(p)), string(p[2:])
}

// Conn is the server side of a connection. Read is for one goroutine;
// Write, Ping and Close may be called from any.
type Conn struct {
	nc      net.Conn
	br      *bufio.Reader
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
	nc, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return nil, err
	}
	// the server's deadlines do not apply to a connection that outlives
	// the request
	if err := nc.SetDeadline(time.Time{}); err != nil {
		nc.Close()
		return nil, err
	}
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + AcceptKey(key) +
		"\r\nSec-WebSocket-Protocol: " + protocol + "\r\n\r\n"
	if _, err := brw.WriteString(resp); err != nil {
		nc.Close()
		return nil, err
	}
	if err := brw.Flush(); err != nil {
		nc.Close()
		return nil, err
	}
	return &Conn{nc: nc, br: brw.Reader, limit: o.Limit, timeout: o.WriteTimeout, reasons: o.Reasons}, nil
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

// Read returns the next text message, answering pings on the way. It
// ends with a *CloseError: the peer's close (answered), or a violation
// this side closed for (binary messages, invalid UTF-8, a message over
// the limit, a protocol error); or with the connection's error.
func (c *Conn) Read() ([]byte, error) {
	var msg []byte
	inMsg := false
	for {
		f, err := ReadFrame(c.br, c.limit, true)
		if err != nil {
			var ce *CloseError
			if errors.As(err, &ce) {
				return nil, c.violation(ce.Code, ce.Reason)
			}
			return nil, err
		}
		switch f.Op {
		case OpPing:
			if err := c.write(OpPong, f.Payload); err != nil {
				return nil, err
			}
			continue
		case OpPong:
			continue
		case OpClose:
			code, reason := ParseClose(f.Payload)
			echo := code
			if code == CloseNoStatus {
				echo = CloseNormal
			}
			c.answer(echo)
			return nil, &CloseError{code, reason}
		case OpBinary:
			return nil, c.violation(CloseUnsupported, "binary messages are not taken")
		case OpText:
			if inMsg {
				return nil, c.violation(CloseProtocol, "a new message inside a fragmented one")
			}
			msg, inMsg = f.Payload, true
		case OpContinuation:
			if !inMsg {
				return nil, c.violation(CloseProtocol, "a continuation outside a message")
			}
			if len(msg)+len(f.Payload) > c.limit {
				return nil, c.violation(CloseTooBig, "message too big")
			}
			msg = append(msg, f.Payload...)
		}
		if f.Fin {
			if !utf8.Valid(msg) {
				return nil, c.violation(CloseInvalidData, "a text message that is not UTF-8")
			}
			return msg, nil
		}
	}
}

// violation closes for a peer's violation and reports it.
func (c *Conn) violation(code int, reason string) error {
	if r, ok := c.reasons[code]; ok {
		reason = r
	}
	_ = c.Close(code, reason)
	return &CloseError{code, reason}
}

// Write sends one text message.
func (c *Conn) Write(msg []byte) error { return c.write(OpText, msg) }

// Ping sends a ping.
func (c *Conn) Ping() error { return c.write(OpPing, nil) }

// write sends one frame within the write timeout; a write that does not
// finish in time closes the connection.
func (c *Conn) write(op byte, p []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrClosed
	}
	return c.send(op, p)
}

func (c *Conn) send(op byte, p []byte) error {
	t := time.AfterFunc(c.timeout, func() { _ = c.nc.Close() })
	err := WriteFrame(c.nc, op, p, nil)
	if !t.Stop() {
		c.closed = true
		return ErrClosed
	}
	return err
}

// Linger is how long a connection this side closed stays open for the
// peer's answering close frame: the write side is shut at once, so the
// peer sees the close frame and end of stream, while data it sent
// meanwhile is still read (closing at once would reset the connection
// and could lose the close frame).
const Linger = 2 * time.Second

// Close sends a close frame with code and reason, shuts the write side
// and closes the connection when the peer answers (Read) or after Linger.
// Only the first close counts.
func (c *Conn) Close(code int, reason string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	err := c.send(OpClose, ClosePayload(code, reason))
	if cw, ok := c.nc.(interface{ CloseWrite() error }); ok && err == nil && cw.CloseWrite() == nil {
		time.AfterFunc(Linger, func() { _ = c.nc.Close() })
		return nil
	}
	_ = c.nc.Close()
	return err
}

// answer answers the peer's close frame (unless this side closed first)
// and closes the connection.
func (c *Conn) answer(code int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.closed = true
		_ = c.send(OpClose, ClosePayload(code, ""))
	}
	_ = c.nc.Close()
}
