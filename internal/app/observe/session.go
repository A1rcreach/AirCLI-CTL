package observe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// exec runs an exec session (session.exec, the control service as itself
// after authorizing service.ext.docker.exec): the registered service's
// backend must offer exec now (a running container). The first frame
// names the container; output streams as it comes; session.input frames
// go to stdin (resize, EOF); the final frame says why it ended, the exit
// code and the bytes each way. It ends when the command ends, the
// client hangs up or sends anything but session.input, after
// api.SessionIdle without traffic, or at api.SessionMax.
func (m *Module) exec(c *module.Call) (any, error) {
	p := c.Params.(*api.ExecCall)
	if c.Recv == nil || c.Emit == nil {
		return nil, fault.User(fault.Invalid, "err.detail.service.runs_only_as_a_session", map[string]string{"name": fmt.Sprint(api.OpSessionExec)}, "%s runs only as a session", api.OpSessionExec)
	}
	s, b, err := m.registered(c.Ctx, p.Service)
	if err != nil {
		return nil, err
	}
	term, ok := b.(spi.Terminal)
	if !ok {
		return nil, fault.User(fault.Unsupported, "err.detail.service.s_runtime_has_no_terminal", map[string]string{"service": fmt.Sprint(p.Service), "runtime": fmt.Sprint(b.Kind())}, "service %s's runtime %s has no terminal", p.Service, b.Kind())
	}
	r := module.BackendRef(s.Ref)
	ob, err := b.Observe(c.Ctx, r)
	if err != nil {
		return nil, err
	}
	if sup := b.Describe(c.Ctx, r, ob).Ext[api.ExtDockerExec]; !sup.OK {
		return nil, refuseText(sup.Reason, "exec in service %s: %s", p.Service, sup.Reason.Key)
	}
	x, err := term.Exec(c.Ctx, r, spi.ExecArgs{Cmd: p.Cmd, User: p.User, TTY: p.TTY, Rows: p.Rows, Cols: p.Cols})
	if err != nil {
		return nil, err
	}
	defer x.Close()
	if err := c.Emit(api.ExecFrame{Container: x.Object()}); err != nil {
		return nil, err
	}
	return pump(c, x, m.Env.Clock.Now)
}

// pump relays a session until it ends (see exec).
func pump(c *module.Call, x spi.ExecStream, now func() time.Time) (api.ExecFrame, error) {
	type out struct {
		data   []byte
		stderr bool
		err    error
	}
	type in struct {
		v   api.SessionInput
		err error
	}
	outs, ins := make(chan out), make(chan in)
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			buf := make([]byte, api.SessionChunk)
			n, stderr, err := x.Read(buf)
			select {
			case outs <- out{buf[:n], stderr, err}:
			case <-done:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	go func() {
		for {
			v, err := c.Recv()
			select {
			case ins <- in{v, err}:
			case <-done:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	var fin api.ExecFrame
	start := now()
	idle := time.NewTimer(api.SessionIdle)
	defer idle.Stop()
	limit := time.NewTimer(api.SessionMax - now().Sub(start))
	defer limit.Stop()
	var once sync.Once
	end := func(why string) { once.Do(func() { fin.Ended = why }) }
	for fin.Ended == "" {
		select {
		case o := <-outs:
			if len(o.data) > 0 {
				fin.BytesOut += int64(len(o.data))
				if err := c.Emit(api.ExecFrame{Data: o.data, Stderr: o.stderr}); err != nil {
					end(api.SessionClient)
					break
				}
			}
			if o.err != nil {
				end(api.SessionExited)
			}
		case i := <-ins:
			switch {
			case i.err != nil:
				end(api.SessionClient)
			case i.v.Rows > 0 || i.v.Cols > 0:
				if err := x.Resize(c.Ctx, i.v.Rows, i.v.Cols); err != nil {
					return fin, err
				}
			case len(i.v.Data) > 0:
				fin.BytesIn += int64(len(i.v.Data))
				if _, err := x.Write(i.v.Data); err != nil && !errors.Is(err, io.ErrClosedPipe) {
					end(api.SessionExited)
				}
			}
			if i.err == nil && i.v.EOF {
				_ = x.CloseWrite()
			}
		case <-idle.C:
			end(api.SessionIdled)
		case <-limit.C:
			end(api.SessionLimit)
		}
		if !idle.Stop() {
			select {
			case <-idle.C:
			default:
			}
		}
		idle.Reset(api.SessionIdle)
	}
	_ = x.Close()
	if fin.Ended == api.SessionExited {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Ctx), 5*time.Second)
		defer cancel()
		for range 20 {
			code, err := x.Exit(ctx)
			if err != nil || code != nil {
				fin.Exit = code
				break
			}
			select {
			case <-ctx.Done():
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	return fin, nil
}
