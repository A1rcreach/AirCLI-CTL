package docker

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/unixhttp"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

var _ spi.Terminal = (*Backend)(nil)

// Exec bounds: arguments, one argument's bytes, a terminal's size.
const (
	ExecMaxArgs = 64
	ExecMaxArg  = 4096
	ExecMaxSize = 1000
)

// execUserRe is a container user: a name or uid, with an optional
// group (user:group).
var execUserRe = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,31}(:[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,31})?$`)

func checkExec(s spi.ExecArgs) error {
	if len(s.Cmd) == 0 || len(s.Cmd) > ExecMaxArgs {
		return fault.User(fault.Invalid, "err.detail.docker.command_1_arguments", map[string]string{"value": fmt.Sprint(ExecMaxArgs)}, "a command has 1 to %d arguments", ExecMaxArgs)
	}
	for _, a := range s.Cmd {
		if len(a) > ExecMaxArg || strings.ContainsRune(a, 0) {
			return fault.User(fault.Invalid, "err.detail.docker.command_argument_most_bytes_nul", map[string]string{"most": fmt.Sprint(ExecMaxArg)}, "a command argument has at most %d bytes and no NUL", ExecMaxArg)
		}
	}
	if s.Cmd[0] == "" {
		return fault.User(fault.Invalid, "err.detail.docker.command_empty", nil, "the command is empty")
	}
	if s.User != "" && !execUserRe.MatchString(s.User) {
		return fault.User(fault.Invalid, "err.detail.docker.invalid_user_name_uid_optionally_group", map[string]string{"user": fmt.Sprint(s.User)}, "invalid user %q (name or uid, optionally :group)", s.User)
	}
	if s.Rows < 0 || s.Cols < 0 || s.Rows > ExecMaxSize || s.Cols > ExecMaxSize {
		return fault.User(fault.Invalid, "err.detail.docker.terminal_1_rows_columns", map[string]string{"value": fmt.Sprint(ExecMaxSize)}, "a terminal is 1 to %d rows and columns", ExecMaxSize)
	}
	return nil
}

// Exec runs the command in the running container: POST
// /containers/{id}/exec, then POST /exec/{id}/start upgraded to the raw
// stream (hijacked), then the terminal's size.
func (b *Backend) Exec(ctx context.Context, r spi.Ref, s spi.ExecArgs) (spi.ExecStream, error) {
	if isProject(&r) {
		return nil, fault.User(fault.Unsupported, "err.detail.docker.compose_not_one_object", nil, "%s", NotOneObject)
	}
	c, err := containerOf(r)
	if err != nil {
		return nil, err
	}
	if err := checkExec(s); err != nil {
		return nil, err
	}
	a, err := b.inspect(ctx, c.ID)
	if err != nil {
		return nil, err
	}
	if a.State.Status != "running" {
		return nil, fault.User(fault.Conflict, "err.detail.docker.container_is_not_running", map[string]string{"container": fmt.Sprint(c.Name), "value": fmt.Sprint(a.State.Status)}, "container %s is %s, not running", c.Name, a.State.Status)
	}
	var created struct {
		ID string `json:"Id"`
	}
	body := map[string]any{"AttachStdin": true, "AttachStdout": true, "AttachStderr": true, "Tty": s.TTY, "Cmd": s.Cmd}
	if s.User != "" {
		body["User"] = s.User
	}
	if err := b.api().call(ctx, http.MethodPost, idPath(c.ID, "/exec"), nil, body, ActTimeout, 64<<10, &created); err != nil {
		return nil, err
	}
	path, err := b.api().versioned(ctx, "/exec/"+created.ID+"/start")
	if err != nil {
		return nil, err
	}
	start, _ := json.Marshal(map[string]any{"Detach": false, "Tty": s.TTY})
	rw, err := unixhttp.Client{Socket: b.Socket}.Upgrade(ctx, http.MethodPost, path, start)
	if err != nil {
		var se *unixhttp.StatusError
		if errors.As(err, &se) {
			return nil, status(se.Status, se.Body)
		}
		return nil, b.api().transport(err)
	}
	x := &execSession{b: b, id: created.ID, object: c.ID, tty: s.TTY, rw: rw}
	if s.TTY && s.Rows > 0 && s.Cols > 0 {
		_ = x.Resize(ctx, s.Rows, s.Cols)
	}
	return x, nil
}

// execSession is a hijacked exec: one raw stream with a terminal, else
// the engine's 8-byte-header frames (stream 1 stdout, 2 stderr).
type execSession struct {
	b      *Backend
	id     string
	object string
	tty    bool
	rw     *unixhttp.Stream

	mu      sync.Mutex
	pending int  // bytes left of the current frame
	stderr  bool // the current frame's stream
	closed  bool
}

func (x *execSession) Object() string { return x.object }

func (x *execSession) Read(p []byte) (int, bool, error) {
	if x.tty {
		n, err := x.rw.Read(p)
		return n, false, err
	}
	for x.pending == 0 {
		var h [8]byte
		if _, err := io.ReadFull(x.rw, h[:]); err != nil {
			if errors.Is(err, io.ErrUnexpectedEOF) {
				err = io.EOF
			}
			return 0, false, err
		}
		x.stderr = h[0] == 2
		x.pending = int(binary.BigEndian.Uint32(h[4:]))
	}
	if len(p) > x.pending {
		p = p[:x.pending]
	}
	n, err := x.rw.Read(p)
	x.pending -= n
	if err == io.EOF && x.pending > 0 {
		err = io.ErrUnexpectedEOF
	}
	return n, x.stderr, err
}

func (x *execSession) Write(p []byte) (int, error) { return x.rw.Write(p) }

// CloseWrite closes stdin (the write half of the stream).
func (x *execSession) CloseWrite() error { return x.rw.CloseWrite() }

func (x *execSession) Resize(ctx context.Context, rows, cols int) error {
	if !x.tty {
		return fault.User(fault.Invalid, "err.detail.docker.session_terminal_resize", nil, "the session has no terminal to resize")
	}
	if rows < 1 || cols < 1 || rows > ExecMaxSize || cols > ExecMaxSize {
		return fault.User(fault.Invalid, "err.detail.docker.terminal_1_rows_columns", map[string]string{"value": fmt.Sprint(ExecMaxSize)}, "a terminal is 1 to %d rows and columns", ExecMaxSize)
	}
	return x.b.api().call(ctx, http.MethodPost, "/exec/"+x.id+"/resize?h="+strconv.Itoa(rows)+"&w="+strconv.Itoa(cols), nil, nil, ActTimeout, 64<<10, nil)
}

// Exit reads GET /exec/{id}/json: the exit code once it is not running.
func (x *execSession) Exit(ctx context.Context) (*int, error) {
	var a struct {
		Running  bool
		ExitCode int
	}
	if err := x.b.api().get(ctx, "/exec/"+x.id+"/json", 64<<10, &a); err != nil {
		return nil, err
	}
	if a.Running {
		return nil, nil
	}
	return &a.ExitCode, nil
}

func (x *execSession) Close() error {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed {
		return nil
	}
	x.closed = true
	return x.rw.Close()
}
