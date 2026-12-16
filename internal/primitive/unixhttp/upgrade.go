package unixhttp

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// UpgradeTimeout bounds the handshake of an upgrade.
const UpgradeTimeout = 30 * time.Second

// Upgrade sends a JSON request asking to switch to a raw stream (the
// Engine API's hijacked exec: Connection: Upgrade, Upgrade: tcp) and
// returns the stream once the server answered 101. The stream outlives
// ctx (which bounds the handshake only) and has CloseWrite: closing the
// write half tells the server its input ended. Another answer is an
// error with its status and the start of its body.
func (c Client) Upgrade(ctx context.Context, method, path string, body []byte) (*Stream, error) {
	req, err := c.request(ctx, method, path, "application/json", body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "tcp")
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return nil, err
	}
	uc := conn.(*net.UnixConn)
	hctx, cancel := context.WithTimeout(ctx, UpgradeTimeout)
	defer cancel()
	// the handshake ends with hctx: a deadline in the past unblocks it
	stop := context.AfterFunc(hctx, func() { _ = uc.SetDeadline(time.Unix(1, 0)) })
	if err := req.Write(uc); err != nil {
		uc.Close()
		return nil, err
	}
	br := bufio.NewReader(uc)
	res, err := http.ReadResponse(br, req)
	if err != nil {
		uc.Close()
		return nil, err
	}
	if res.StatusCode != http.StatusSwitchingProtocols {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 4<<10))
		res.Body.Close()
		uc.Close()
		return nil, &StatusError{Status: res.StatusCode, Body: b}
	}
	if !stop() {
		uc.Close()
		return nil, hctx.Err()
	}
	return &Stream{br: br, c: uc}, nil
}

// Stream is an upgraded connection.
type Stream struct {
	br *bufio.Reader
	c  *net.UnixConn
}

func (s *Stream) Read(p []byte) (int, error)  { return s.br.Read(p) }
func (s *Stream) Write(p []byte) (int, error) { return s.c.Write(p) }
func (s *Stream) Close() error                { return s.c.Close() }

// CloseWrite closes the write half: the server reads the end of input.
func (s *Stream) CloseWrite() error { return s.c.CloseWrite() }

// StatusError is a server's refusal of an upgrade: its status and the
// start of its body.
type StatusError struct {
	Status int
	Body   []byte
}

func (e *StatusError) Error() string { return fmt.Sprintf("status %d: %s", e.Status, e.Body) }
