// Package wsdial is the client side of a websocket for tests, backed by
// github.com/coder/websocket.
package wsdial

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	cws "github.com/coder/websocket"
)

// Conn is a client connection.
type Conn struct {
	ws *cws.Conn
	// Protocol is the subprotocol the server chose.
	Protocol string
}

// Dial upgrades GET rawURL (http://host:port/path) with the headers h
// (Host in h overrides the request's host; Origin, Cookie,
// Sec-WebSocket-Protocol and the like go as given). A refused upgrade
// returns the server's response (body read into the returned bytes) and
// no connection.
func Dial(rawURL string, h http.Header) (*Conn, *http.Response, []byte, error) {
	wsURL := rawURL
	if strings.HasPrefix(wsURL, "http://") {
		wsURL = "ws://" + strings.TrimPrefix(wsURL, "http://")
	} else if strings.HasPrefix(wsURL, "https://") {
		wsURL = "wss://" + strings.TrimPrefix(wsURL, "https://")
	}
	opts := &cws.DialOptions{
		HTTPHeader:      http.Header{},
		CompressionMode: cws.CompressionDisabled,
	}
	for name, vs := range h {
		switch http.CanonicalHeaderKey(name) {
		case "Host":
			if len(vs) > 0 {
				opts.Host = vs[0]
			}
		case "Sec-Websocket-Protocol":
			for _, v := range vs {
				for _, p := range strings.Split(v, ",") {
					if p = strings.TrimSpace(p); p != "" {
						opts.Subprotocols = append(opts.Subprotocols, p)
					}
				}
			}
		default:
			opts.HTTPHeader[name] = append([]string(nil), vs...)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ws, resp, err := cws.Dial(ctx, wsURL, opts)
	if err != nil {
		if resp != nil && resp.StatusCode != http.StatusSwitchingProtocols {
			var body []byte
			if resp.Body != nil {
				body, _ = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
			}
			return nil, resp, body, nil
		}
		return nil, resp, nil, err
	}
	ws.SetReadLimit(1 << 20)
	return &Conn{ws: ws, Protocol: ws.Subprotocol()}, resp, nil, nil
}

// Send sends v as one JSON text message.
func (c *Conn) Send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.SendText(b)
}

// SendText sends raw bytes as a text message.
func (c *Conn) SendText(payload []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return c.ws.Write(ctx, cws.MessageText, payload)
}

// SendBinary sends raw bytes as a binary message.
func (c *Conn) SendBinary(payload []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return c.ws.Write(ctx, cws.MessageBinary, payload)
}

// Message reads the next text message and decodes it into v.
func (c *Conn) Message(v any) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	typ, data, err := c.ws.Read(ctx)
	if err != nil {
		return err
	}
	if typ != cws.MessageText {
		return fmt.Errorf("wsdial: message type %v", typ)
	}
	return json.Unmarshal(data, v)
}

// Closed reads until the server's close frame and returns its code and
// reason (skipping messages).
func (c *Conn) Closed() (int, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for {
		_, _, err := c.ws.Read(ctx)
		if err == nil {
			continue
		}
		var ce cws.CloseError
		if errors.As(err, &ce) {
			return int(ce.Code), ce.Reason, nil
		}
		return 0, "", err
	}
}

// Close closes the connection immediately.
func (c *Conn) Close() error { return c.ws.CloseNow() }
