// Package apiclient connects to airctld and performs API calls.
package apiclient

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// DefaultSocket is the host agent socket path.
const DefaultSocket = "/run/airctl/api.sock"

// CTLSocket is the control service's local socket: the CLI's endpoint for
// every request except root's machine-side ones.
const CTLSocket = "/run/airctl-ctl/ctl.sock"

// UnavailableError means the host agent could not be reached.
type UnavailableError struct{ Err error }

func (e *UnavailableError) Error() string { return "airctl daemon unavailable: " + e.Err.Error() }

// Client is one connection.
type Client struct {
	c        net.Conn
	seq      atomic.Int64
	poisoned atomic.Bool
}

// Dial connects to the host agent socket.
func Dial(path string) (*Client, error) {
	c, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		return nil, &UnavailableError{err}
	}
	return &Client{c: c}, nil
}

// Wrap makes a client of an open connection (the control service's TCP link
// after its hello frame).
func Wrap(c net.Conn) *Client { return &Client{c: c} }

// Close closes the connection.
func (c *Client) Close() error {
	c.poisoned.Store(true)
	return c.c.Close()
}

// poison closes the underlying connection and permanently marks the client
// unusable so an aborted or desynchronized stream can never pollute a
// subsequent request on the same connection.
func (c *Client) poison() {
	c.poisoned.Store(true)
	_ = c.c.Close()
}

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

// StreamContext performs a request with cancellation and calls fn for each response.
// If ctx is canceled before the stream completes naturally, the underlying
// connection is closed and poisoned immediately.
func (c *Client) StreamContext(ctx context.Context, op api.Op, params any, fn func(raw json.RawMessage, more bool) error) error {
	return c.StreamAsContext(ctx, Envelope{}, op, params, fn)
}

// Envelope is what a delegated request adds to the frame: the
// delegation token of the logged-in user, the channel and the
// confirmation of a write. Only the delegate account's connections may
// send a token.
type Envelope struct {
	Token, Via string
	// NodeID is the node the request runs on.
	NodeID string
	// Acting is the account a control service request is forwarded for.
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
	return c.exchange(context.Background(), env, op, params, nil, fn)
}

// StreamAsContext is StreamAs with context cancellation.
func (c *Client) StreamAsContext(ctx context.Context, env Envelope, op api.Op, params any, fn func(raw json.RawMessage, more bool) error) error {
	return c.exchange(ctx, env, op, params, nil, fn)
}

// SessionAs runs a session operation (api.Spec.Session) on this
// connection, which it owns: after the request each input source gives
// goes out as a session.input frame while fn takes the responses, up to
// the final one. A source error ends the session: the connection closes
// and the host side sees the hang-up.
func (c *Client) SessionAs(env Envelope, op api.Op, params any, source func() (api.SessionInput, error), fn func(raw json.RawMessage, more bool) error) error {
	return c.exchange(context.Background(), env, op, params, source, fn)
}

func (c *Client) exchange(ctx context.Context, env Envelope, op api.Op, params any, source func() (api.SessionInput, error), fn func(raw json.RawMessage, more bool) error) error {
	if c.poisoned.Load() {
		return &UnavailableError{Err: net.ErrClosed}
	}
	if ctx != nil && ctx.Err() != nil {
		c.poison()
		return ctx.Err()
	}
	if params == nil {
		params = api.Empty{}
	}
	pb, err := json.Marshal(params)
	if err != nil {
		return err
	}
	if ctx != nil && ctx.Done() != nil {
		done := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case <-done:
			case <-ctx.Done():
				c.poison()
			}
		}()
		defer func() {
			close(done)
			wg.Wait()
		}()
	}
	id := strconv.FormatInt(c.seq.Add(1), 10)
	if err := api.WriteFrame(c.c, api.Request{ID: id, Op: op, Params: pb, Token: env.Token, Via: env.Via, Acting: env.Acting, NodeID: env.NodeID}); err != nil {
		c.poison()
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		return &UnavailableError{err}
	}
	if source != nil {
		go func() {
			for {
				in, err := source()
				if err != nil {
					c.poison()
					return
				}
				if api.WriteFrame(c.c, api.SessionInputFrame(id, in)) != nil {
					return
				}
			}
		}()
	}
	for {
		raw, err := api.ReadFrame(c.c)
		if err != nil {
			c.poison()
			if ctx != nil && ctx.Err() != nil {
				return ctx.Err()
			}
			return &UnavailableError{fmt.Errorf("connection closed: %w", err)}
		}
		var resp api.Response
		if err := json.Unmarshal(raw, &resp); err != nil {
			c.poison()
			return err
		}
		if resp.ID == "" && resp.Error != nil {
			// the connection was refused before any request was read
			// (an unbound uid, too many connections)
			c.poison()
			return resp.Error
		}
		if resp.ID != id {
			c.poison()
			return fmt.Errorf("response id mismatch")
		}
		if !resp.OK {
			if resp.More {
				c.poison()
			}
			if resp.Error == nil {
				return api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), "malformed error response")
			}
			if resp.RequestID != "" {
				// the id finds the request in the audit chain and the journal log
				return fmt.Errorf("%w (request %s)", resp.Error, resp.RequestID)
			}
			return resp.Error
		}
		if err := fn(resp.Result, resp.More); err != nil {
			if resp.More {
				// Server has not finished streaming; close and poison the
				// connection so leftover frames can never leak into a later call.
				c.poison()
			}
			return err
		}
		if !resp.More {
			return nil
		}
	}
}

// Raw sends an arbitrary frame (used by abuse tests) and returns the reply.
func (c *Client) Raw(frame any) (api.Response, error) {
	if c.poisoned.Load() {
		return api.Response{}, &UnavailableError{Err: net.ErrClosed}
	}
	if err := api.WriteFrame(c.c, frame); err != nil {
		c.poison()
		return api.Response{}, err
	}
	raw, err := api.ReadFrame(c.c)
	if err != nil {
		c.poison()
		return api.Response{}, err
	}
	var resp api.Response
	if err = json.Unmarshal(raw, &resp); err != nil {
		c.poison()
	}
	return resp, err
}
