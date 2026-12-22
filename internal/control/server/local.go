package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/peercred"
)

// LocalSocket is the control service's socket for the local CLI. Any local
// user may connect (mode 0666); the peer's uid, read from the kernel,
// decides who it is.
const LocalSocket = apiclient.CTLSocket

// Resolver maps a local peer's uid to a caller (refusing unbound uids).
type Resolver interface {
	ResolveUID(ctx context.Context, uid uint32) (module.Caller, error)
}

// Dispatch runs one request for a caller under a request id and sends its
// responses (several for a stream).
type Dispatch func(ctx context.Context, caller module.Caller, requestID string, req api.Request, send func(api.Response) bool)

// Local serves the local socket: length-prefixed JSON frames, one
// request after another per connection.
type Local struct {
	Resolve  Resolver
	Dispatch Dispatch
	// NewID makes request ids.
	NewID func() string
}

// ListenLocal creates the local socket at path (replacing a stale one) with
// mode 0666.
func ListenLocal(path string) (*net.UnixListener, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o666); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// Serve accepts connections until l is closed.
func (s *Local) Serve(ctx context.Context, l *net.UnixListener) error {
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.conn(ctx, c)
	}
}

func (s *Local) conn(ctx context.Context, c *net.UnixConn) {
	defer c.Close()
	cred, err := peercred.Of(c)
	var caller module.Caller
	if err == nil {
		caller, err = s.Resolve.ResolveUID(ctx, cred.UID)
	}
	for {
		raw, rerr := api.ReadFrame(c)
		if rerr != nil {
			return
		}
		var req api.Request
		if derr := api.DecodeStrict(raw, &req); derr != nil {
			_ = api.WriteFrame(c, api.Response{Error: api.AsError(derr)})
			return
		}
		if err != nil {
			// an unbound or disabled uid gets one refusal, then the connection closes
			_ = api.WriteFrame(c, api.Response{ID: req.ID, Error: api.ErrorText(api.CodeDenied, api.Detail("err.detail.denied"), fmt.Sprintf("%v", err))})
			return
		}
		if req.Token != "" || req.Via != "" || req.Confirm != "" || req.Acting != nil {
			_ = api.WriteFrame(c, api.Response{ID: req.ID, Error: api.ErrorText(api.CodeInvalid, api.Detail("err.detail.http.local_socket_fields"), "the local socket takes no token, channel or web confirmation")})
			return
		}
		// node_id is accepted so the CLI --node flag can name the execution node.
		alive := true
		// a session operation reads its input frames off this connection
		// and owns it: the connection closes when the session ends
		rctx := module.WithInbound(ctx, func() ([]byte, error) { return api.ReadFrame(c) })
		s.Dispatch(rctx, caller, s.NewID(), req, func(r api.Response) bool {
			if alive && api.WriteFrame(c, r) != nil {
				alive = false
			}
			return alive
		})
		if api.Ops[req.Op].Session {
			return
		}
		if !alive {
			return
		}
	}
}
