// Package execx is the only place that starts external processes. Every call
// is an argv vector (never a shell), with a timeout, stdin from /dev/null
// unless input is given, and an explicit environment.
package execx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// DefaultEnv is the environment for child processes.
var DefaultEnv = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", "LC_ALL=C.UTF-8"}

// Options tunes one invocation.
type Options struct {
	Stdin      []byte
	Env        []string // nil → DefaultEnv
	Timeout    time.Duration
	Credential *syscall.Credential // drop to this identity (root caller only)
	Dir        string
	Stdout     interface{ Write([]byte) (int, error) } // stream stdout instead of buffering
	// Stderr streams stderr of a Start process (nil: discarded).
	Stderr io.Writer
	// ExtraFiles are inherited by a Start process as descriptors 3, 4, …
	// (the caller keeps and closes its own copies).
	ExtraFiles []*os.File
}

// Result of a finished process.
type Result struct {
	Stdout []byte
	Stderr []byte
	Code   int
}

// Error is returned when the process could not run or exited non-zero.
type Error struct {
	Argv   []string
	Code   int
	Stderr string
	Err    error
}

func (e *Error) Error() string {
	msg := strings.TrimSpace(e.Stderr)
	if len(msg) > 400 {
		msg = msg[:400]
	}
	if e.Err != nil {
		return fmt.Sprintf("%s: %v %s", e.Argv[0], e.Err, msg)
	}
	return fmt.Sprintf("%s exited %d: %s", e.Argv[0], e.Code, msg)
}

// Is reports the kind fault.CommandFailed.
func (e *Error) Is(target error) bool { return target == fault.CommandFailed }

// Run executes argv and returns its result. A non-zero exit is an *Error
// (with the Result still returned for callers that inspect it).
func Run(ctx context.Context, argv []string, o Options) (Result, error) {
	if len(argv) == 0 || !strings.HasPrefix(argv[0], "/") {
		return Result{}, &Error{Argv: append(argv, ""), Err: errors.New("argv[0] must be an absolute path")}
	}
	if o.Timeout == 0 {
		o.Timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	const maxCapture = 16 << 20
	stdout := limitedBuffer{max: maxCapture}
	stderr := limitedBuffer{max: maxCapture}
	cmd := command(ctx, argv, o, &stdout, &stderr)
	err := cmd.Run()
	res := Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
	if cmd.ProcessState != nil {
		res.Code = cmd.ProcessState.ExitCode()
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return res, &Error{Argv: argv, Code: res.Code, Stderr: stderr.String()}
		}
		return res, &Error{Argv: argv, Code: -1, Stderr: stderr.String(), Err: err}
	}
	return res, nil
}

// command builds the process of argv under o: explicit environment,
// working directory /, its own process group killed with ctx, killed
// with the parent too.
func command(ctx context.Context, argv []string, o Options, stdout, stderr io.Writer) *exec.Cmd {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = o.Env
	if cmd.Env == nil {
		cmd.Env = DefaultEnv
	}
	cmd.Dir = o.Dir
	if cmd.Dir == "" {
		cmd.Dir = "/"
	}
	if o.Stdin != nil {
		cmd.Stdin = bytes.NewReader(o.Stdin)
	}
	cmd.Stdout = stdout
	if o.Stdout != nil {
		cmd.Stdout = o.Stdout
	}
	cmd.Stderr = stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL, Credential: o.Credential}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	return cmd
}

// Process is a process started in the background by Start.
type Process struct {
	cmd  *exec.Cmd
	done chan struct{}
	err  error
}

// Start starts argv in the background under the same rules as Run
// (absolute argv[0], no shell, explicit environment); o.Timeout does not
// apply: the process ends with ctx or Stop. Stdout goes to o.Stdout,
// stderr to o.Stderr (nil: discarded); o.ExtraFiles are inherited from
// descriptor 3 on.
func Start(ctx context.Context, argv []string, o Options) (*Process, error) {
	if len(argv) == 0 || !strings.HasPrefix(argv[0], "/") {
		return nil, &Error{Argv: append(argv, ""), Err: errors.New("argv[0] must be an absolute path")}
	}
	stderr := io.Writer(io.Discard)
	if o.Stderr != nil {
		stderr = o.Stderr
	}
	cmd := command(ctx, argv, o, io.Discard, stderr)
	cmd.ExtraFiles = o.ExtraFiles
	if err := cmd.Start(); err != nil {
		return nil, &Error{Argv: argv, Code: -1, Err: err}
	}
	p := &Process{cmd: cmd, done: make(chan struct{})}
	go func() { p.err = cmd.Wait(); close(p.done) }()
	return p, nil
}

// Wait waits for the process to end.
func (p *Process) Wait() error {
	<-p.done
	return p.err
}

// PID is the process's id.
func (p *Process) PID() int { return p.cmd.Process.Pid }

// Done is closed when the process has ended (Wait then returns at once).
func (p *Process) Done() <-chan struct{} { return p.done }

// Stop kills the process group and waits for it.
func (p *Process) Stop() {
	_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
	<-p.done
}

// Replace replaces the current process image with argv (execve: no
// shell, no search path). It returns only on failure.
func Replace(argv, env []string) error {
	if len(argv) == 0 || !strings.HasPrefix(argv[0], "/") {
		return errors.New("argv[0] must be an absolute path")
	}
	return syscall.Exec(argv[0], argv, env)
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if rem := b.max - b.buf.Len(); rem > 0 {
		if len(p) > rem {
			b.buf.Write(p[:rem])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *limitedBuffer) Bytes() []byte  { return b.buf.Bytes() }
func (b *limitedBuffer) String() string { return b.buf.String() }
