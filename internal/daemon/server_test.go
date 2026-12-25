package daemon_test

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/daemon"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
)

type stubSession struct {
	h        *stubHandler
	peer     access.Peer
	delegate bool
}

func (s *stubSession) Delegate() bool                 { return s.delegate }
func (s *stubSession) Inbound(func() ([]byte, error)) {}

func (s *stubSession) Handle(ctx context.Context, raw []byte, reply func(api.Response) bool) bool {
	if s.h.onHandle != nil {
		return s.h.onHandle(ctx, s, raw, reply)
	}
	var req api.Request
	if err := json.Unmarshal(raw, &req); err != nil {
		_ = reply(api.Response{OK: false, Error: api.ErrorText(api.CodeInvalid, api.Detail("err.detail.bad_json"), err.Error())})
		return false
	}
	return reply(api.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{}`)})
}

func (s *stubSession) Reject(_ context.Context, reason string, _ error) {
	s.h.mu.Lock()
	s.h.rejects = append(s.h.rejects, reason)
	s.h.mu.Unlock()
}

type stubHandler struct {
	delegate bool
	onHandle func(ctx context.Context, sess *stubSession, raw []byte, reply func(api.Response) bool) bool

	mu      sync.Mutex
	opened  []access.Peer
	rejects []string
}

func (h *stubHandler) Open(_ context.Context, peer access.Peer) (daemon.Session, error) {
	h.mu.Lock()
	h.opened = append(h.opened, peer)
	h.mu.Unlock()
	return &stubSession{h: h, peer: peer, delegate: h.delegate}, nil
}

func (h *stubHandler) rejectedReasons() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.rejects...)
}

func startServer(t *testing.T, h *stubHandler, maxPerUID int) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "daemon.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	srv := &daemon.Server{
		Handler:   h,
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Clock:     clock.System{},
		MaxPerUID: maxPerUID,
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, l, daemon.PeerCredAdmission{})
	}()
	t.Cleanup(func() {
		cancel()
		_ = l.Close()
		<-done
	})
	return sock
}

func dialSock(t *testing.T, sock string) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func roundTrip(t *testing.T, c net.Conn, req any) (api.Response, error) {
	t.Helper()
	writeErr := api.WriteFrame(c, req)
	if writeErr != nil && !errors.Is(writeErr, syscall.EPIPE) && !errors.Is(writeErr, syscall.ECONNRESET) {
		return api.Response{}, writeErr
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	raw, err := api.ReadFrame(c)
	if err != nil {
		if writeErr != nil {
			return api.Response{}, writeErr
		}
		return api.Response{}, err
	}
	var r api.Response
	return r, json.Unmarshal(raw, &r)
}

func ping(id string) api.Request {
	return api.Request{ID: id, Op: api.OpSystemHealth, Params: json.RawMessage(`{}`)}
}

// SEC-D3 (unit): identity is the kernel peer credential (SO_PEERCRED),
// not anything in the request.
func TestPeerCredentialIsIdentity(t *testing.T) {
	t.Parallel()
	h := &stubHandler{delegate: true}
	sock := startServer(t, h, 4)

	r, err := roundTrip(t, dialSock(t, sock), ping("1"))
	if err != nil || !r.OK || r.ID != "1" {
		t.Fatalf("%+v %v", r, err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.opened) != 1 || h.opened[0].UID != uint32(os.Getuid()) || h.opened[0].PID != int32(os.Getpid()) {
		t.Fatalf("peer credentials: %+v", h.opened)
	}
}

// When Handle returns false (e.g. invalid envelope), Server closes the connection.
func TestHandlerFalseClosesConnection(t *testing.T) {
	t.Parallel()
	h := &stubHandler{
		delegate: true,
		onHandle: func(_ context.Context, _ *stubSession, _ []byte, reply func(api.Response) bool) bool {
			_ = reply(api.Response{OK: false, Error: api.ErrorText(api.CodeInvalid, api.Detail("err.detail.bad_envelope"), "bad envelope")})
			return false
		},
	}
	sock := startServer(t, h, 4)
	c := dialSock(t, sock)
	r, err := roundTrip(t, c, map[string]any{"id": "2", "op": "identity.whoami", "params": map[string]any{}, "user": "root"})
	if err != nil || r.OK || r.Error.Code != api.CodeInvalid {
		t.Fatalf("envelope: %+v %v", r, err)
	}
	if _, err := roundTrip(t, c, ping("3")); err == nil {
		t.Fatal("connection should be closed")
	}
}

func TestOversizeFrameClosesConnection(t *testing.T) {
	t.Parallel()
	h := &stubHandler{delegate: true}
	sock := startServer(t, h, 4)
	c := dialSock(t, sock)
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], 64<<20)
	_, _ = c.Write(hdr[:])
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection should be closed")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		for _, reason := range h.rejectedReasons() {
			if reason == "bad frame" {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no bad frame reject recorded: %v", h.rejectedReasons())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The control service's link may hold more connections than MaxPerUID (up to
// MaxDelegate), while a non-delegate peer is capped at MaxPerUID.
func TestCTLLinkConnectionAllowance(t *testing.T) {
	t.Parallel()
	h := &stubHandler{delegate: true}
	sock := startServer(t, h, 4)
	for i := 0; i < 6; i++ {
		if r, err := roundTrip(t, dialSock(t, sock), ping("x")); err != nil || !r.OK {
			t.Fatalf("delegate conn %d: %+v %v", i, r, err)
		}
	}

	nonDel := &stubHandler{delegate: false}
	sock2 := startServer(t, nonDel, 2)
	for i := 0; i < 2; i++ {
		if r, err := roundTrip(t, dialSock(t, sock2), ping("ok")); err != nil || !r.OK {
			t.Fatalf("non-delegate conn %d: %+v %v", i, r, err)
		}
	}
	if r, err := roundTrip(t, dialSock(t, sock2), ping("over")); err != nil || r.OK || r.Error == nil || r.Error.Code != api.CodeDenied {
		t.Fatalf("expected too many connections denial, got %+v %v", r, err)
	}
}

// A peer that hangs up during a long wait cancels the request context and
// gives its connection slot back at once.
func TestHangUpEndsWait(t *testing.T) {
	t.Parallel()
	entered := make(chan struct{}, daemon.MaxDelegate)
	h := &stubHandler{
		delegate: true,
		onHandle: func(ctx context.Context, _ *stubSession, raw []byte, reply func(api.Response) bool) bool {
			var req api.Request
			_ = json.Unmarshal(raw, &req)
			if req.Op == api.OpEventsFetch {
				entered <- struct{}{}
				<-ctx.Done()
				return false
			}
			return reply(api.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{}`)})
		},
	}
	sock := startServer(t, h, 4)
	var conns []net.Conn
	for i := 0; i < daemon.MaxDelegate; i++ {
		c := dialSock(t, sock)
		if err := api.WriteFrame(c, api.Request{ID: "f", Op: api.OpEventsFetch, Params: json.RawMessage(`{}`)}); err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	for i := 0; i < daemon.MaxDelegate; i++ {
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatalf("only %d/%d waits entered", i, daemon.MaxDelegate)
		}
	}
	for _, c := range conns {
		c.Close()
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		r, err := roundTrip(t, dialSock(t, sock), ping("after"))
		if err == nil && r.OK {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the slots of hung-up waits are still taken: %+v %v", r, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
