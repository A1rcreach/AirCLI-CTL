// Package module is the control plane's module base: the operation
// definition, the call a handler gets and the contract a module declares.
// Modules see neither the dispatcher, the wiring nor each other.
package module

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// Effect is what an operation does: Read changes nothing; Write changes
// the CTL service's data (and, through a plan, the machine).
type Effect int

// Effects.
const (
	Read Effect = iota + 1
	Write
)

// Caller is who a request is from, as the entry established it: the
// account and the channel ("cli", "web", "oidc", "remote").
type Caller struct {
	User string
	Via  string
}

// Call is one request as a handler sees it. Params is the decoded
// parameter struct (a pointer made by OpDef.Params).
type Call struct {
	Ctx       context.Context
	Caller    Caller
	RequestID string
	Params    any
	// ExecSeq is set by a handler whose request reached the daemon: the
	// daemon's exec_log seq, written to the result record.
	ExecSeq int64
}

// Handler runs an operation.
type Handler func(c *Call) (any, error)

// OpDef is one operation of a module.
type OpDef struct {
	Op      api.Op
	Effect  Effect
	Params  func() any
	Handler Handler
}

// Module is what the wiring assembles: a named set of operations.
type Module interface {
	Name() string
	Ops() []OpDef
}
