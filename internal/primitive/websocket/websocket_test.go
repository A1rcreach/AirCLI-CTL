package websocket

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Frames of every length class round-trip, masked or not; a frame with
// the wrong masking, over the limit or a long control frame is a
// protocol violation with its close code.
func TestFrameCodec(t *testing.T) {
	key := [4]byte{1, 2, 3, 4}
	for _, n := range []int{0, 1, 125, 126, 0xffff, 0x10000} {
		p := bytes.Repeat([]byte{'x'}, n)
		for _, mask := range []*[4]byte{nil, &key} {
			var b bytes.Buffer
			if err := WriteFrame(&b, OpText, p, mask); err != nil {
				t.Fatal(err)
			}
			f, err := ReadFrame(&b, 1<<20, mask != nil)
			if err != nil || !f.Fin || f.Op != OpText || !bytes.Equal(f.Payload, p) {
				t.Fatalf("n=%d masked=%t: %v %d", n, mask != nil, err, len(f.Payload))
			}
		}
	}
	code := func(err error) int {
		var ce *CloseError
		if errors.As(err, &ce) {
			return ce.Code
		}
		return 0
	}
	var b bytes.Buffer
	_ = WriteFrame(&b, OpText, []byte("hi"), nil)
	if _, err := ReadFrame(&b, 100, true); code(err) != CloseProtocol {
		t.Fatalf("unmasked frame to a server: %v", err)
	}
	b.Reset()
	_ = WriteFrame(&b, OpText, make([]byte, 200), &key)
	if _, err := ReadFrame(&b, 100, true); code(err) != CloseTooBig {
		t.Fatalf("frame over the limit: %v", err)
	}
	b.Reset()
	_ = WriteFrame(&b, OpPing, make([]byte, 126), &key)
	if _, err := ReadFrame(&b, 1000, true); code(err) != CloseProtocol {
		t.Fatalf("long control frame: %v", err)
	}
	if c, r := ParseClose(ClosePayload(CloseTooBig, strings.Repeat("r", 200))); c != CloseTooBig || len(r) != 123 {
		t.Fatalf("close payload %d %d", c, len(r))
	}
	if c, _ := ParseClose(nil); c != CloseNoStatus {
		t.Fatalf("empty close %d", c)
	}
}

// client is a raw client connection of the tests.
type client struct {
	nc net.Conn
	br *bufio.Reader
}

var testKey = [4]byte{9, 8, 7, 6}

func (c *client) frame(fin bool, op byte, p []byte) {
	var b bytes.Buffer
	_ = WriteFrame(&b, op, p, &testKey)
	raw := b.Bytes()
	if !fin {
		raw[0] &^= 0x80
	}
	_, _ = c.nc.Write(raw)
}

func (c *client) next(t *testing.T) Frame {
	t.Helper()
	f, err := ReadFrame(c.br, 1<<20, false)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// dial upgrades GET / on srv with the headers given (a full valid set by
// default) and returns the response and, on 101, the connection.
func dial(t *testing.T, srv *httptest.Server, h map[string]string) (*http.Response, *client) {
	t.Helper()
	nc, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nc.Close() })
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	for k, v := range map[string]string{"Upgrade": "websocket", "Connection": "keep-alive, Upgrade", "Sec-WebSocket-Version": "13",
		"Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Protocol": "other, test.proto"} {
		req.Header.Set(k, v)
	}
	for k, v := range h {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	if err := req.Write(nc); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(nc)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp, nil
	}
	return resp, &client{nc: nc, br: br}
}

// The handshake: a valid upgrade gets 101 with the RFC's accept key and
// the subprotocol; a missing subprotocol, wrong version or bad key is a
// HandshakeError answered by the caller. On the connection: fragments
// reassemble, pings are answered, binary messages and messages over the
// limit close with the configured reason, a client close is echoed.
func TestAcceptAndRead(t *testing.T) {
	type got struct {
		msgs [][]byte
		err  error
	}
	results := make(chan got, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := Accept(w, r, Options{Protocol: "test.proto", Limit: 64, WriteTimeout: time.Second, Reasons: map[int]string{CloseUnsupported: "reason.binary"}})
		if err != nil {
			var he *HandshakeError
			if !errors.As(err, &he) {
				t.Errorf("accept: %v", err)
			}
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var g got
		for {
			m, err := c.Read()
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
		resp, c := dial(t, srv, h)
		if c != nil || resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: %d", name, resp.StatusCode)
		}
		if name == "version" && resp.Header.Get("Sec-WebSocket-Version") != Version {
			t.Fatalf("version mismatch without the supported version")
		}
	}

	resp, c := dial(t, srv, nil)
	if c == nil || resp.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" || resp.Header.Get("Sec-WebSocket-Protocol") != "test.proto" {
		t.Fatalf("upgrade: %d %v", resp.StatusCode, resp.Header)
	}
	c.frame(false, OpText, []byte("hel"))
	c.frame(true, OpPing, []byte("p"))
	c.frame(true, OpContinuation, []byte("lo"))
	if f := c.next(t); f.Op != OpPong || string(f.Payload) != "p" {
		t.Fatalf("pong %+v", f)
	}
	if f := c.next(t); f.Op != OpText || string(f.Payload) != "echo:hello" {
		t.Fatalf("message %+v", f)
	}
	c.frame(true, OpBinary, []byte{1})
	f := c.next(t)
	if code, reason := ParseClose(f.Payload); f.Op != OpClose || code != CloseUnsupported || reason != "reason.binary" {
		t.Fatalf("binary close %+v", f)
	}
	g := <-results
	var ce *CloseError
	if len(g.msgs) != 1 || !errors.As(g.err, &ce) || ce.Code != CloseUnsupported {
		t.Fatalf("server saw %q %v", g.msgs, g.err)
	}

	_, c = dial(t, srv, nil)
	c.frame(false, OpText, bytes.Repeat([]byte{'a'}, 40))
	c.frame(true, OpContinuation, bytes.Repeat([]byte{'a'}, 40))
	f = c.next(t)
	if code, _ := ParseClose(f.Payload); code != CloseTooBig {
		t.Fatalf("over the limit: %+v", f)
	}
	<-results

	_, c = dial(t, srv, nil)
	c.frame(true, OpText, []byte{0xff, 0xfe})
	f = c.next(t)
	if code, _ := ParseClose(f.Payload); code != CloseInvalidData {
		t.Fatalf("not utf-8: %+v", f)
	}
	<-results

	_, c = dial(t, srv, nil)
	c.frame(true, OpClose, ClosePayload(CloseNormal, "bye"))
	f = c.next(t)
	if code, _ := ParseClose(f.Payload); f.Op != OpClose || code != CloseNormal {
		t.Fatalf("close echo %+v", f)
	}
	g = <-results
	if !errors.As(g.err, &ce) || ce.Code != CloseNormal || ce.Reason != "bye" {
		t.Fatalf("client close %v", g.err)
	}
}

// A peer that stops reading cannot hold the writer: a write that does not
// finish within the timeout closes the connection; the server's close
// sends its frame once and shuts the write side.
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
	_, _ = dial(t, srv, nil)
	select {
	case err := <-done:
		if !errors.Is(err, ErrClosed) {
			t.Fatalf("stalled write: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a stalled write held the writer")
	}

	_, c := dial(t, srv, map[string]string{"X-Close": "1"})
	<-closed
	fr := c.next(t)
	if code, reason := ParseClose(fr.Payload); fr.Op != OpClose || code != ClosePolicy || reason != "reason.x" {
		t.Fatalf("close %+v", fr)
	}
	if _, err := ReadFrame(c.br, 100, false); err != io.EOF {
		t.Fatalf("after the close frame: %v (want end of stream)", err)
	}
}
