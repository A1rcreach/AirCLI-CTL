// Package execx is the only place that starts external processes. Every call
// is an argv vector (never a shell), with a timeout, stdin from /dev/null
// unless input is given, and an explicit environment.
package execx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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

// Is reports the kind fault.Exec.
func (e *Error) Is(target error) bool { return target == fault.Exec }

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
	var stdout, stderr bytes.Buffer
	if o.Stdout != nil {
		cmd.Stdout = o.Stdout
	} else {
		cmd.Stdout = &stdout
	}
	cmd.Stderr = &stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL, Credential: o.Credential}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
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

// Replace replaces the current process image with argv (execve: no
// shell, no search path). It returns only on failure.
func Replace(argv, env []string) error {
	if len(argv) == 0 || !strings.HasPrefix(argv[0], "/") {
		return errors.New("argv[0] must be an absolute path")
	}
	return syscall.Exec(argv[0], argv, env)
}
