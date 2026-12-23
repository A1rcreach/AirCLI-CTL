package websocket

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	cws "github.com/coder/websocket"
)

func rawHandshake(t *testing.T, srv *httptest.Server, h map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"Upgrade":                "websocket",
		"Connection":             "keep-alive, Upgrade",
		"Sec-WebSocket-Version":  "13",
		"Sec-WebSocket-Key":      "dGhlIHNhbXBsZSBub25jZQ==",
		"Sec-WebSocket-Protocol": "other, test.proto",
	} {
		req.Header.Set(k, v)
	}
	for k, v := range h {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func dialWS(t *testing.T, srv *httptest.Server, h http.Header) (*cws.Conn, *http.Response) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/"
	c, resp, err := cws.Dial(ctx, wsURL, &cws.DialOptions{
		Subprotocols:    []string{"other", "test.proto"},
		HTTPHeader:      h,
		CompressionMode: cws.CompressionDisabled,
	})
	if err != nil {
		t.Fatalf("dial %s: %v", wsURL, err)
	}
	t.Cleanup(func() { _ = c.CloseNow() })
	return c, resp
}

func TestAcceptAndRead(t *testing.T) {
	type got struct {
		msgs [][]byte
		err  error
	}
	results := make(chan got, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := Accept(w, r, Options{
			Protocol:     "test.proto",
			Limit:        64,
			WriteTimeout: time.Second,
			Reasons:      map[int]string{CloseUnsupported: "reason.binary"},
		})
		if err != nil {
			var he *HandshakeError
			if !errors.As(err, &he) {
				t.Errorf("accept: %v", err)
			}
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defer c.Close(CloseNormal, "")
		var g got
		for {
			m, err := c.Read(r.Context())
			if err != nil {
				g.err = err
				break
			}
			g.msgs = append(g.msgs, m)
			_ = c.Write(append([]byte("echo:"), m...))
		}
		results <- g
	}))
	defer srv.Close()

	for name, h := range map[string]map[string]string{
		"no subprotocol": {"Sec-WebSocket-Protocol": "other"},
		"version":        {"Sec-WebSocket-Version": "8"},
		"key":            {"Sec-WebSocket-Key": "short"},
		"not an upgrade": {"Upgrade": ""},
	} {
		resp := rawHandshake(t, srv, h)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: %d", name, resp.StatusCode)
		}
		if name == "version" && resp.Header.Get("Sec-WebSocket-Version") != Version {
			t.Fatalf("version mismatch without the supported version")
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, resp := dialWS(t, srv, nil)
	if resp.Header.Get("Sec-WebSocket-Protocol") != "test.proto" {
		t.Fatalf("subprotocol = %q", resp.Header.Get("Sec-WebSocket-Protocol"))
	}
	// coder/websocket processes incoming pongs inside Read, so read concurrently
	// while sending Ping and then a text message to unblock Read.
	type readRes struct {
		typ  cws.MessageType
		data []byte
		err  error
	}
	readCh := make(chan readRes, 1)
	go func() {
		typ, data, err := c.Read(ctx)
		readCh <- readRes{typ, data, err}
	}()
	if err := c.Ping(ctx); err != nil {
		t.Fatalf("ping: %v", err)
	}
	if err := c.Write(ctx, cws.MessageText, []byte("hello")); err != nil {
		t.Fatalf("write: %v", err)
	}
	rr := <-readCh
	if rr.err != nil || rr.typ != cws.MessageText || string(rr.data) != "echo:hello" {
		t.Fatalf("echo: %v %v %q", rr.typ, rr.err, rr.data)
	}
	if err := c.Write(ctx, cws.MessageBinary, []byte{1}); err != nil {
		t.Fatalf("write binary: %v", err)
	}
	_, _, err := c.Read(ctx)
	if cws.CloseStatus(err) != cws.StatusUnsupportedData {
		t.Fatalf("binary close = %v", err)
	}
	var cce cws.CloseError
	if !errors.As(err, &cce) || cce.Reason != "reason.binary" {
		t.Fatalf("binary reason = %v", err)
	}
	g := <-results
	var ce *CloseError
	if len(g.msgs) != 1 || !errors.As(g.err, &ce) || ce.Code != CloseUnsupported {
		t.Fatalf("server saw %q %v", g.msgs, g.err)
	}

	// Over limit
	c, _ = dialWS(t, srv, nil)
	_ = c.Write(ctx, cws.MessageText, bytes.Repeat([]byte{'a'}, 80))
	_, _, err = c.Read(ctx)
	if cws.CloseStatus(err) != cws.StatusMessageTooBig {
		t.Fatalf("over limit = %v", err)
	}
	<-results

	// Invalid UTF-8
	c, _ = dialWS(t, srv, nil)
	_ = c.Write(ctx, cws.MessageText, []byte{0xff, 0xfe})
	_, _, err = c.Read(ctx)
	if cws.CloseStatus(err) != cws.StatusInvalidFramePayloadData {
		t.Fatalf("invalid utf8 = %v", err)
	}
	<-results

	// Clean client close
	c, _ = dialWS(t, srv, nil)
	_ = c.Close(cws.StatusNormalClosure, "bye")
	g = <-results
	if !errors.As(g.err, &ce) || ce.Code != CloseNormal || ce.Reason != "bye" {
		t.Fatalf("client close = %v", g.err)
	}
}

func TestReadHonorsContextCancel(t *testing.T) {
	readDone := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := Accept(w, r, Options{Protocol: "test.proto", Limit: 64, WriteTimeout: time.Second})
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close(CloseNormal, "")
		_, err = c.Read(ctx)
		readDone <- err
	}))
	defer srv.Close()

	c0, _ := dialWS(t, srv, nil)
	defer c0.CloseNow()
	cancel()
	select {
	case err := <-readDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Read after cancel = %v, want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Read blocked after context cancel")
	}
}

func TestWriteTimeoutAndClose(t *testing.T) {
	done := make(chan error, 1)
	closed := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := Accept(w, r, Options{Protocol: "test.proto", Limit: 64, WriteTimeout: 100 * time.Millisecond})
		if err != nil {
			t.Error(err)
			return
		}
		if r.Header.Get("X-Close") != "" {
			_ = c.Close(ClosePolicy, "reason.x")
			_ = c.Close(CloseNormal, "")
			if err := c.Write([]byte("late")); !errors.Is(err, ErrClosed) {
				t.Errorf("write after close: %v", err)
			}
			close(closed)
			return
		}
		big := make([]byte, 1<<20)
		for {
			if err := c.Write(big); err != nil {
				done <- err
				return
			}
		}
	}))
	defer srv.Close()

	c0, _ := dialWS(t, srv, nil)
	defer c0.CloseNow()
	select {
	case err := <-done:
		if !errors.Is(err, ErrClosed) {
			t.Fatalf("stalled write: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a stalled write held the writer")
	}

	c, _ := dialWS(t, srv, http.Header{"X-Close": {"1"}})
	defer c.CloseNow()
	_, _, err := c.Read(context.Background())
	<-closed
	var ce cws.CloseError
	if !errors.As(err, &ce) || int(ce.Code) != ClosePolicy || ce.Reason != "reason.x" {
		t.Fatalf("close = %v", err)
	}
}
