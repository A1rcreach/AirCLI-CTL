package api

import "encoding/json"

// The control service authorizes every request of an account (refactor-plan
// T-08); the host agent only checks that a request comes over the
// authenticated channel (control-service) or from local root (local-root). The control
// service decides in two steps: state.target asks the host agent for the
// facts policy needs about the target of an operation it does not own,
// then the request is forwarded carrying Acting: who the account is and
// the grant the control service decided on. The host agent runs the handler with
// that grant; a write whose target changed since describe fails the
// revision check (AIR-CONFLICT).

// OpStateTarget reports the facts policy needs about the target of an
// operation (the control service's link only).
const OpStateTarget Op = "state.target"

// OpStateClasses lists the policy class of every daemon operation (the
// control service's link and local root only): the control service checks which
// operations a permission may name.
const OpStateClasses Op = "state.classes"

// ClassesResult maps each daemon operation to its policy class name.
type ClassesResult struct {
	Classes map[string]string `json:"classes"`
}

// Acting is the account a forwarded request runs for and the grant the
// control service decided on. Only the control service's link may send one.
type Acting struct {
	// Account is the account; UID its host uid (0 when unbound), for the
	// journal and the audit record.
	Account string `json:"account"`
	UID     uint32 `json:"uid,omitempty"`
	// Host is the host user bound to the account (empty when unbound).
	Host string `json:"host,omitempty"`
	// Via names the channel the account came in on ("cli", "web").
	Via   string `json:"via"`
	Grant Grant  `json:"grant"`
}

// Scopes of a grant: what a read shows and whether a write may go beyond
// the account's own resources.
const (
	ScopeFull   = "full"
	ScopeOwn    = "own"
	ScopePublic = "public"
)

// Grant is the control service's decision on a forwarded request.
type Grant struct {
	Rule string `json:"rule"`
	// ReasonCode is the decision's reason as a fixed word (the contract's
	// reason_codes); Detail says it in English for logs and errors.
	ReasonCode string `json:"reason_code"`
	Detail     string `json:"detail"`
	Scope      string `json:"scope"`
	// Revision is the target's revision state.target reported: the
	// host agent refuses a write when the target has changed since.
	Revision int64 `json:"revision,omitempty"`
}

// DescribeParams names the operation and its params; Acting on the
// request is the account the facts are for (ownership).
type DescribeParams struct {
	Op     Op              `json:"op"`
	Params json.RawMessage `json:"params"`
}

// Described is the answer to state.target: the built-in class of the
// operation and the facts of its target.
type Described struct {
	Class    string   `json:"class"`
	Resource Resource `json:"resource"`
}

// Resource is what policy needs about the target of an operation.
type Resource struct {
	Kind      string `json:"kind"`
	Name      string `json:"name,omitempty"`
	Owner     string `json:"owner,omitempty"`
	HostOwner string `json:"host_owner,omitempty"`
	Revision  int64  `json:"revision,omitempty"`
}
