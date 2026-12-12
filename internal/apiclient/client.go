// Package apiclient connects to airctld and performs API calls.
package apiclient

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// DefaultSocket is the daemon socket path.
const DefaultSocket = "/run/airctl/api.sock"

// CTLSocket is the CTL service's local socket: the CLI's endpoint for
// every request except root's machine-side ones.
const CTLSocket = "/run/airctl-ctl/ctl.sock"

// UnavailableError means the daemon could not be reached.
type UnavailableError struct{ Err error }

func (e *UnavailableError) Error() string { return "airctl daemon unavailable: " + e.Err.Error() }

// Client is one connection.
type Client struct {
	c   net.Conn
	seq atomic.Int64
}

// Dial connects to the daemon socket.
func Dial(path string) (*Client, error) {
	c, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		return nil, &UnavailableError{err}
	}
	return &Client{c: c}, nil
}

// Wrap makes a client of an open connection (the CTL service's TCP link
// after its hello frame).
func Wrap(c net.Conn) *Client { return &Client{c: c} }

// Close closes the connection.
func (c *Client) Close() error { return c.c.Close() }

// Call performs a request and decodes the result into out (may be nil).
func (c *Client) Call(op api.Op, params any, out any) error {
	return c.Stream(op, params, func(raw json.RawMessage, more bool) error {
		if more || out == nil {
			return nil
		}
		return json.Unmarshal(raw, out)
	})
}

// Stream performs a request and calls fn for each response.
func (c *Client) Stream(op api.Op, params any, fn func(raw json.RawMessage, more bool) error) error {
	return c.StreamAs(Envelope{}, op, params, fn)
}

// Envelope is what a delegated request adds to the frame: the
// delegation token of the logged-in user, the channel and the
// confirmation of a write. Only the delegate account's connections may
// send a token.
type Envelope struct {
	Token, Via, Confirm string
	// Acting is the account a CTL service request is forwarded for.
	Acting *api.Acting
}

// CallAs sends one request with an envelope and decodes its final result.
func (c *Client) CallAs(env Envelope, op api.Op, params any, out any) error {
	return c.StreamAs(env, op, params, func(raw json.RawMessage, more bool) error {
		if more || out == nil {
			return nil
		}
		return json.Unmarshal(raw, out)
	})
}

// StreamAs is Stream with an envelope.
func (c *Client) StreamAs(env Envelope, op api.Op, params any, fn func(raw json.RawMessage, more bool) error) error {
	if params == nil {
		params = api.Empty{}
	}
	pb, err := json.Marshal(params)
	if err != nil {
		return err
	}
	id := strconv.FormatInt(c.seq.Add(1), 10)
	if err := api.WriteFrame(c.c, api.Request{ID: id, Op: op, Params: pb, Token: env.Token, Via: env.Via, Confirm: env.Confirm, Acting: env.Acting}); err != nil {
		return &UnavailableError{err}
	}
	for {
		raw, err := api.ReadFrame(c.c)
		if err != nil {
			return &UnavailableError{fmt.Errorf("connection closed: %w", err)}
		}
		var resp api.Response
		if err := json.Unmarshal(raw, &resp); err != nil {
			return err
		}
		if resp.ID == "" && resp.Error != nil {
			// the connection was refused before any request was read
			// (an unbound uid, too many connections)
			return resp.Error
		}
		if resp.ID != id {
			return fmt.Errorf("response id mismatch")
		}
		if !resp.OK {
			if resp.Error == nil {
				return api.Errorf(api.CodeInternal, "malformed error response")
			}
			if resp.RequestID != "" {
				// the id finds the request in the audit chain and the journal log
				return fmt.Errorf("%w (request %s)", resp.Error, resp.RequestID)
			}
			return resp.Error
		}
		if err := fn(resp.Result, resp.More); err != nil {
			return err
		}
		if !resp.More {
			return nil
		}
	}
}

// Raw sends an arbitrary frame (used by abuse tests) and returns the reply.
func (c *Client) Raw(frame any) (api.Response, error) {
	if err := api.WriteFrame(c.c, frame); err != nil {
		return api.Response{}, err
	}
	raw, err := api.ReadFrame(c.c)
	if err != nil {
		return api.Response{}, err
	}
	var resp api.Response
	err = json.Unmarshal(raw, &resp)
	return resp, err
}
