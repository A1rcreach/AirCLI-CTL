package spi

import "context"

// Terminal is the optional interactive sessions of a backend: a command
// run in the object (a container) with its streams attached.
type Terminal interface {
	Exec(ctx context.Context, r Ref, spec ExecArgs) (ExecStream, error)
}

// ExecArgs is the command of a session: argv (no shell unless it names
// one), the user ("" = the object's own), a terminal of Rows x Cols or
// plain streams.
type ExecArgs struct {
	Cmd        []string
	User       string
	TTY        bool
	Rows, Cols int
}

// ExecStream is a running session.
type ExecStream interface {
	// Object is what the session runs in (the container ID).
	Object() string
	// Read reads the next output into p: with a terminal one stream,
	// else stdout or stderr (Stderr reports which); io.EOF once the
	// command closed its output.
	Read(p []byte) (n int, stderr bool, err error)
	// Write writes to the command's stdin; CloseWrite closes it.
	Write(p []byte) (int, error)
	CloseWrite() error
	// Resize resizes the terminal.
	Resize(ctx context.Context, rows, cols int) error
	// Exit is the command's exit code once it ended (nil while it runs).
	Exit(ctx context.Context) (*int, error)
	// Close ends the session (the command gets its stdin closed and,
	// with a terminal, a hangup).
	Close() error
}
