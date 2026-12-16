package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// execCmd is the command of the session extension d (docker exec): it
// opens an exec session in a service's container (high risk, audited
// from open to close).
func (e *env) execCmd(d api.ExtDescriptor, use string) *cobra.Command {
	var user string
	var plain bool
	c := &cobra.Command{Use: use + " NAME -- CMD [ARG...]", Short: "run a command in a docker service's container (an audited session)",
		Long: "Runs CMD (argv, no shell unless it names one) in the service's container; put -- before it when it has flags. Input goes to the command and its output comes back; " +
			"on a terminal the session gets one (raw, sized and resized like yours) unless -T. The exit status is the command's. " +
			"Who opened it, the command, how it ended, the exit code and the byte counts are audited; what is typed or printed is not.",
		Args: cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, a []string) error {
			if at := cmd.ArgsLenAtDash(); at != -1 && at != 1 {
				return usagef("usage: service ext docker exec NAME -- CMD [ARG...]")
			}
			if err := e.confirm(fmt.Sprintf("exec %s in service %s?", strings.Join(a[1:], " "), a[0])); err != nil {
				return err
			}
			return e.exec(d.Op(), a[0], a[1:], user, !plain)
		}}
	c.Flags().StringVarP(&user, "user", "u", "", "run as this user (default: the container's)")
	c.Flags().BoolVarP(&plain, "no-tty", "T", false, "no terminal, even when stdin is one")
	e.yesFlag(c)
	return c
}

// exec runs the session: stdin (raw on a terminal) goes out as
// session.input frames, window size changes as resizes, the end of
// stdin as EOF; frames print to stdout or stderr.
func (e *env) exec(op api.Op, name string, cmd []string, user string, tty bool) error {
	p := api.ExecParams{Name: name, Cmd: cmd, User: user}
	fd := -1
	if f, ok := e.in.(*os.File); ok {
		if _, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS); err == nil {
			fd = int(f.Fd())
		}
	}
	p.TTY = tty && fd >= 0
	if p.TTY {
		p.Rows, p.Cols = winsize(fd)
	}
	c, env, err := e.connect(op, true)
	if err != nil {
		return err
	}
	defer c.Close()
	inputs := make(chan api.SessionInput)
	done := make(chan struct{})
	defer close(done)
	put := func(in api.SessionInput) bool {
		select {
		case inputs <- in:
			return true
		case <-done:
			return false
		}
	}
	if p.TTY {
		old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
		if err != nil {
			return err
		}
		raw := *old
		raw.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
		raw.Oflag &^= unix.OPOST
		raw.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
		raw.Cflag &^= unix.CSIZE | unix.PARENB
		raw.Cflag |= unix.CS8
		raw.Cc[unix.VMIN], raw.Cc[unix.VTIME] = 1, 0
		if err := unix.IoctlSetTermios(fd, unix.TCSETS, &raw); err != nil {
			return err
		}
		defer unix.IoctlSetTermios(fd, unix.TCSETS, old)
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, unix.SIGWINCH)
		defer signal.Stop(sig)
		go func() {
			for {
				select {
				case <-sig:
					r, c := winsize(fd)
					if r > 0 && !put(api.SessionInput{Rows: r, Cols: c}) {
						return
					}
				case <-done:
					return
				}
			}
		}()
	}
	go func() {
		buf := make([]byte, api.SessionChunk)
		for {
			n, err := e.in.Read(buf)
			if n > 0 && !put(api.SessionInput{Data: append([]byte(nil), buf[:n]...)}) {
				return
			}
			if err != nil {
				put(api.SessionInput{EOF: true})
				return
			}
		}
	}()
	source := func() (api.SessionInput, error) {
		select {
		case in := <-inputs:
			return in, nil
		case <-done:
			return api.SessionInput{}, io.EOF
		}
	}
	var fin api.ExecFrame
	err = c.SessionAs(env, op, p, source, func(raw json.RawMessage, more bool) error {
		var f api.ExecFrame
		if err := json.Unmarshal(raw, &f); err != nil {
			return err
		}
		if !more {
			fin = f
			return nil
		}
		w := e.out
		if f.Stderr {
			w = os.Stderr
		}
		_, err := w.Write(f.Data)
		return err
	})
	if err != nil {
		return err
	}
	if fin.Ended != api.SessionExited {
		return &exitStatus{code: 1, msg: "session ended: " + fin.Ended}
	}
	if fin.Exit != nil && *fin.Exit != 0 {
		return &exitStatus{code: *fin.Exit}
	}
	return nil
}

// winsize is the terminal's rows and columns (0 when unknown).
func winsize(fd int) (int, int) {
	ws, err := unix.IoctlGetWinsize(fd, unix.TIOCGWINSZ)
	if err != nil || ws.Row == 0 || ws.Col == 0 {
		return 0, 0
	}
	return min(int(ws.Row), api.ExecMaxSize), min(int(ws.Col), api.ExecMaxSize)
}
