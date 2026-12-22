package api

import (
	"encoding/json"
	"fmt"
	"time"
)

// Interactive sessions (S7): the only streaming in both directions. A
// session operation (Spec.Session) owns its connection from its request
// until its final response: the client sends session.input frames on the
// same connection, the server streams results (More=true) and ends with
// a final one. The control service relays a session over a dedicated
// link connection of its own (session.exec on the host agent).
const (
	// OpSessionInput is the frame a client sends inside a session (a
	// Request whose params are SessionInput). It is never an operation
	// of its own: outside a session both dispatchers refuse it
	// (AIR-DENIED, audited).
	OpSessionInput Op = "session.input"
	// OpSessionExec (host agent, internal; the control service as
	// itself, after authorizing service.ext.docker.exec) runs a command
	// in a registered service's container and streams it (ExecCall in,
	// ExecFrame out).
	OpSessionExec Op = "session.exec"
)

// Session bounds: a session with neither input nor output for
// SessionIdle ends, and none lasts longer than SessionMax; a command has
// at most ExecMaxArgs arguments; one input or output frame carries at
// most SessionChunk bytes.
const (
	SessionIdle  = 30 * time.Minute
	SessionMax   = 8 * time.Hour
	ExecMaxArgs  = 64
	ExecMaxSize  = 1000 // terminal rows or columns
	SessionChunk = 32 << 10
)

// The web session channel, the HTTP entry's transport of a session:
// GET SessionChannelPath upgraded to a websocket speaking SessionProtocol.
// Each text message is one frame of the CLI connections' protocol: the
// client sends the session's request first, then session.input frames;
// the server sends the responses. A message the client sends carries at
// most SessionMessageMax bytes (a full SessionChunk, base64, fits).
const (
	SessionChannelPath = "/api/session/channel"
	SessionProtocol    = "airctl.session"
	SessionMessageMax  = 64 << 10
)

// Why a session ended (ExecFrame.Ended).
const (
	SessionExited = "exited" // the command ended
	SessionClient = "client" // the client hung up or sent a frame that is not session.input
	SessionIdled  = "idle"   // SessionIdle without input or output
	SessionLimit  = "limit"  // SessionMax reached
)

// SessionInput is one frame a client sends inside a session: Data to
// the command's stdin, a terminal resize (Rows and Cols both set) or
// EOF (stdin closed).
type SessionInput struct {
	Data []byte `json:"data,omitempty"`
	Rows int    `json:"rows,omitempty"`
	Cols int    `json:"cols,omitempty"`
	EOF  bool   `json:"eof,omitempty"`
}

// ReadSessionInput decodes a frame read inside a session: only a
// session.input request is one.
func ReadSessionInput(raw []byte) (SessionInput, error) {
	var req Request
	var in SessionInput
	if err := DecodeStrict(raw, &req); err != nil {
		return in, err
	}
	if req.Op != OpSessionInput {
		return in, ErrorText(CodeInvalid, Detail("err.detail.identity.session_frame", "op", string(req.Op)), fmt.Sprintf("only %s frames are read inside a session, not %q", OpSessionInput, req.Op))
	}
	if err := DecodeStrict(req.Params, &in); err != nil {
		return in, err
	}
	if len(in.Data) > SessionChunk {
		return in, ErrorText(CodeInvalid, Detail("err.detail.identity.session_chunk", "bytes", fmt.Sprintf("%d", SessionChunk)), fmt.Sprintf("a session input frame carries at most %d bytes", SessionChunk))
	}
	return in, nil
}

// SessionInputFrame is the frame that sends in (request id id).
func SessionInputFrame(id string, in SessionInput) Request {
	b, _ := json.Marshal(in)
	return Request{ID: id, Op: OpSessionInput, Params: b}
}

// ExecParams opens an exec session in the service's container: Cmd
// (argv, no shell unless it names one), as User ("" = the container's
// user), with a terminal (TTY, sized Rows x Cols) or plain streams.
type ExecParams struct {
	Name string   `json:"name"`
	Cmd  []string `json:"cmd"`
	User string   `json:"user,omitempty"`
	TTY  bool     `json:"tty,omitempty"`
	Rows int      `json:"rows,omitempty"`
	Cols int      `json:"cols,omitempty"`
}

// ExecCall is what the control service asks the host agent for
// (session.exec): the session (its id, as the audit names it) in the
// service's container.
type ExecCall struct {
	Session string   `json:"session"`
	Service string   `json:"service"`
	Cmd     []string `json:"cmd"`
	User    string   `json:"user,omitempty"`
	TTY     bool     `json:"tty,omitempty"`
	Rows    int      `json:"rows,omitempty"`
	Cols    int      `json:"cols,omitempty"`
}

// ExecFrame is one frame of an exec session: the first names the
// container (Container), then output (Data; Stderr for the error stream
// without a terminal); the final one says why it ended (Ended), the
// command's exit code (Exit, when it exited) and the bytes each way.
type ExecFrame struct {
	Container string `json:"container,omitempty"`
	Data      []byte `json:"data,omitempty"`
	Stderr    bool   `json:"stderr,omitempty"`
	Ended     string `json:"ended,omitempty"`
	Exit      *int   `json:"exit,omitempty"`
	BytesIn   int64  `json:"bytes_in,omitempty"`
	BytesOut  int64  `json:"bytes_out,omitempty"`
}
