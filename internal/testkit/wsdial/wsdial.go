// Package wsdial is the client side of a websocket for tests: it dials
// a server, speaks the upgrade and sends masked frames through the codec
// of primitive/websocket.
package wsdial

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/websocket"
)

// Conn is a client connection.
type Conn struct {
	nc net.Conn
	br *bufio.Reader
	// Protocol is the subprotocol the server chose.
	Protocol string
}

// Dial upgrades GET rawURL (http://host:port/path) with the headers h
// (Host in h overrides the request's host; Origin, Cookie,
// Sec-WebSocket-Protocol and the like go as given). A refused upgrade
// returns the server's response (body read into the returned bytes) and
// no connection.
func Dial(rawURL string, h http.Header) (*Conn, *http.Response, []byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, nil, nil, err
	}
	nc, err := net.Dial("tcp", u.Host)
	if err != nil {
		return nil, nil, nil, err
	}
	var k [16]byte
	_, _ = rand.Read(k[:])
	key := base64.StdEncoding.EncodeToString(k[:])
	req := &http.Request{Method: http.MethodGet, URL: u, Host: u.Host, Header: http.Header{}, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1}
	for name, vs := range h {
		if name == "Host" {
			req.Host = vs[0]
			continue
		}
		req.Header[name] = vs
	}
	if req.Header.Get("Upgrade") == "" {
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Connection", "Upgrade")
	}
	if req.Header.Get("Sec-WebSocket-Version") == "" {
		req.Header.Set("Sec-WebSocket-Version", websocket.Version)
	}
	req.Header.Set("Sec-WebSocket-Key", key)
	if err := req.Write(nc); err != nil {
		nc.Close()
		return nil, nil, nil, err
	}
	br := bufio.NewReader(nc)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		nc.Close()
		return nil, nil, nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(resp.Body)
		nc.Close()
		return nil, resp, body, nil
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != websocket.AcceptKey(key) {
		nc.Close()
		return nil, resp, nil, errors.New("wsdial: wrong Sec-WebSocket-Accept")
	}
	return &Conn{nc: nc, br: br, Protocol: resp.Header.Get("Sec-WebSocket-Protocol")}, resp, nil, nil
}

// Frame sends one masked frame.
func (c *Conn) Frame(op byte, payload []byte) error {
	var m [4]byte
	_, _ = rand.Read(m[:])
	return websocket.WriteFrame(c.nc, op, payload, &m)
}

// Send sends v as one JSON text message.
func (c *Conn) Send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.Frame(websocket.OpText, b)
}

// Next reads the next frame from the server (unmasked), at most limit
// bytes; a close frame comes back as a *websocket.CloseError.
func (c *Conn) Next(limit int) (websocket.Frame, error) {
	f, err := websocket.ReadFrame(c.br, limit, false)
	if err != nil {
		return f, err
	}
	if f.Op == websocket.OpPing {
		_ = c.Frame(websocket.OpPong, f.Payload)
	}
	if f.Op == websocket.OpClose {
		code, reason := websocket.ParseClose(f.Payload)
		return f, &websocket.CloseError{Code: code, Reason: reason}
	}
	return f, nil
}

// Message reads frames until a text message (skipping pings) and decodes
// it into v.
func (c *Conn) Message(v any) error {
	for {
		f, err := c.Next(1 << 20)
		if err != nil {
			return err
		}
		switch f.Op {
		case websocket.OpPing, websocket.OpPong:
			continue
		case websocket.OpText:
			return json.Unmarshal(f.Payload, v)
		default:
			return fmt.Errorf("wsdial: frame op %d", f.Op)
		}
	}
}

// Closed reads until the server's close frame and returns its code and
// reason (skipping messages).
func (c *Conn) Closed() (int, string, error) {
	for {
		_, err := c.Next(1 << 20)
		var ce *websocket.CloseError
		if errors.As(err, &ce) {
			return ce.Code, ce.Reason, nil
		}
		if err != nil {
			return 0, "", err
		}
	}
}

// Close closes the connection without a close frame (a client gone).
func (c *Conn) Close() error { return c.nc.Close() }
