// Package unixhttp is HTTP over a unix socket: the dial, the timeouts
// and the response size limit, for the local APIs airctl talks to
// (Caddy's admin API, the Docker Engine API).
package unixhttp

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

// Client talks HTTP to the server on one unix socket.
type Client struct {
	Socket string
	// Timeout bounds one Do call, the answer read included (0 = 5s);
	// streams are bounded by their context only.
	Timeout time.Duration
	// Limit bounds the body Do reads (0 = 4 MiB).
	Limit int64
	// Header is sent with each request beside the content type (nil =
	// none).
	Header http.Header
}

// Response is an answer Do read: the status, the headers and the body,
// Cut when the body was longer than the limit (Body then holds the
// first Limit bytes).
type Response struct {
	Status int
	Header http.Header
	Body   []byte
	Cut    bool
}

// OK reports a 2xx status.
func (r Response) OK() bool { return r.Status >= 200 && r.Status < 300 }

var transportCache sync.Map // socket string -> *http.Transport

func unixTransport(socket string) *http.Transport {
	if v, ok := transportCache.Load(socket); ok {
		return v.(*http.Transport)
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     30 * time.Second,
	}
	actual, _ := transportCache.LoadOrStore(socket, tr)
	return actual.(*http.Transport)
}

func (c Client) http(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: unixTransport(c.Socket)}
}

func (c Client) request(ctx context.Context, method, path, contentType string, body []byte) (*http.Request, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, rd)
	if err != nil {
		return nil, err
	}
	for k, v := range c.Header {
		req.Header[k] = v
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return req, nil
}

// Do sends one request (path with its query; body nil = none) and reads
// the answer up to the limit. An error is a transport failure (the
// socket is absent, refused, not permitted, or the server did not
// answer in time); any HTTP status is a Response.
func (c Client) Do(ctx context.Context, method, path, contentType string, body []byte) (Response, error) {
	timeout, limit := c.Timeout, c.Limit
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if limit <= 0 {
		limit = 4 << 20
	}
	req, err := c.request(ctx, method, path, contentType, body)
	if err != nil {
		return Response{}, err
	}
	res, err := c.http(timeout).Do(req)
	if err != nil {
		return Response{}, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return Response{}, err
	}
	out := Response{Status: res.StatusCode, Header: res.Header, Body: b}
	if int64(len(b)) > limit {
		out.Body, out.Cut = b[:limit], true
	}
	return out, nil
}

// Upload sends a request whose body is read from body as it goes (an
// archive) and reads the answer like Do.
func (c Client) Upload(ctx context.Context, method, path, contentType string, body io.Reader) (Response, error) {
	timeout, limit := c.Timeout, c.Limit
	if limit <= 0 {
		limit = 4 << 20
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, body)
	if err != nil {
		return Response{}, err
	}
	for k, v := range c.Header {
		req.Header[k] = v
	}
	req.Header.Set("Content-Type", contentType)
	res, err := c.http(timeout).Do(req)
	if err != nil {
		return Response{}, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return Response{}, err
	}
	out := Response{Status: res.StatusCode, Header: res.Header, Body: b}
	if int64(len(b)) > limit {
		out.Body, out.Cut = b[:limit], true
	}
	return out, nil
}

// Stream sends a request whose answer is read as it arrives (an event
// feed, a log, a pull's progress; body nil = none, else JSON); it ends
// when ctx ends or the server closes. The caller closes the body. A
// non-2xx answer is returned with its body unread.
func (c Client) Stream(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	ct := ""
	if body != nil {
		ct = "application/json"
	}
	req, err := c.request(ctx, method, path, ct, body)
	if err != nil {
		return nil, err
	}
	return c.http(0).Do(req)
}
