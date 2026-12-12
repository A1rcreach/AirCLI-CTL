package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/keyring"
)

// ViaRemote is the channel of the remote CLI entry's requests.
const ViaRemote = "cli-remote"

// Remote serves the remote CLI entry: a loopback TCP listener remote
// airctl instances reach through an SSH tunnel. A connection is admitted
// once, by its first frame proving the hot-reloaded link key
// (api.LinkHello; the current version, or the previous one during its
// grace period). Every request then names the channel cli-remote and
// carries the session token of the account signed in with "identity
// login --remote" (none for login itself), resolved like a web session.
type Remote struct {
	Keys     *keyring.Ring
	Bearer   Bearer
	Dispatch Dispatch
	NewID    func() string
	Now      func() time.Time
	Log      *slog.Logger
	// Timeout bounds the wait for the hello frame (0 = 5s).
	Timeout time.Duration
}

// ListenRemote listens on addr, which must be a loopback address:port.
func ListenRemote(addr string) (net.Listener, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil || !ap.Addr().IsLoopback() {
		return nil, fmt.Errorf("remote_cli.listen %q: want a loopback address:port", addr)
	}
	return net.Listen("tcp", addr)
}

// Serve accepts connections until l is closed.
func (s *Remote) Serve(ctx context.Context, l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.conn(ctx, c)
	}
}

// admit checks the hello frame (the proof is compared in constant time
// and never logged).
func (s *Remote) admit(c net.Conn) bool {
	t := s.Timeout
	if t == 0 {
		t = 5 * time.Second
	}
	_ = c.SetReadDeadline(s.Now().Add(t))
	defer c.SetReadDeadline(time.Time{})
	raw, err := api.ReadFrame(c)
	if err != nil {
		return false
	}
	var h api.LinkHello
	return api.DecodeStrict(raw, &h) == nil && s.Keys.Verify(h.Version, h.Proof)
}

func (s *Remote) conn(ctx context.Context, c net.Conn) {
	defer c.Close()
	if !s.admit(c) {
		s.Log.Warn("remote cli: connection not admitted", "remote", c.RemoteAddr().String())
		_ = api.WriteFrame(c, api.Response{Error: api.Errorf(api.CodeDenied, "connection not admitted")})
		return
	}
	for {
		raw, err := api.ReadFrame(c)
		if err != nil {
			return
		}
		var req api.Request
		if derr := api.DecodeStrict(raw, &req); derr != nil {
			_ = api.WriteFrame(c, api.Response{Error: api.AsError(derr)})
			return
		}
		if req.Via != ViaRemote || req.Confirm != "" || req.Acting != nil {
			_ = api.WriteFrame(c, api.Response{ID: req.ID, Error: api.Errorf(api.CodeInvalid, "the remote CLI entry takes channel %s, no web confirmation and no acting user", ViaRemote)})
			return
		}
		caller := module.Caller{Delegate: did.RemoteCLI, Via: ViaRemote}
		if req.Token != "" {
			caller, err = s.Bearer(ctx, req.Token, did.RemoteCLI, ViaRemote)
			if err != nil {
				_ = api.WriteFrame(c, api.Response{ID: req.ID, Error: api.AsError(err)})
				continue
			}
		}
		req.Token, req.Via = "", ""
		alive := true
		s.Dispatch(ctx, caller, s.NewID(), req, func(r api.Response) bool {
			if alive && api.WriteFrame(c, r) != nil {
				alive = false
			}
			return alive
		})
		if !alive {
			return
		}
	}
}
