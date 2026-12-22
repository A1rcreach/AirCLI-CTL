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
// operation (the control service's link only). Authorization metadata
// comes from the contract table (api.Spec.Class), not from the host agent.
const OpStateTarget Op = "state.target"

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
	// Control is the Hub's decision sent to a Spoke. Only the node
	// tunnel may carry it. The Spoke converts it to Grant for the
	// local daemon.
	Control *Control `json:"control,omitempty"`
}

// Control is the Hub's authorization decision for a Spoke execution.
type Control struct {
	Allow            bool     `json:"allow"`
	Rule             string   `json:"rule"`
	ReasonCode       string   `json:"reason_code"`
	Detail           string   `json:"detail"`
	Scope            []string `json:"scope,omitempty"`
	AuthzRevision    int64    `json:"authz_revision,omitempty"`
	ResourceRevision int64    `json:"resource_revision,omitempty"`
	// Adopt is Hub's service.adopt decision for service.create when an
	// existing unit may be taken over. Spoke Execute reads it; it does
	// not authorize again.
	Adopt bool `json:"adopt,omitempty"`
	// Apply is Hub's reconcile.apply decision for issuing a plan id.
	// Spoke Execute reads it; it does not authorize again.
	Apply bool `json:"apply,omitempty"`
	// Show is Hub's service.show verdict per service name for scoped
	// reconcile.plan / reconcile.status execution. Missing entries are
	// denied (fail-closed).
	Show map[string]bool `json:"show,omitempty"`
	// DropPlan asks Spoke Execute to delete a stored plan after a failed
	// request or an authorization change that withdrew plan issuance.
	// Clients cannot send Acting.
	DropPlan string `json:"drop_plan,omitempty"`
}

// Grant is the control service's decision on a forwarded request.
type Grant struct {
	Rule string `json:"rule"`
	// ReasonCode is the decision's reason as a fixed word (the contract's
	// reason_codes); Detail says it in English for logs and errors.
	ReasonCode string `json:"reason_code"`
	Detail     string `json:"detail"`
	// Fields are the result fields the allow grants; empty means every
	// field the operation declares. The control service crops the reply.
	Fields []string `json:"fields,omitempty"`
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

// Described is the answer to state.target: the facts of the target.
// Authorization metadata comes from api.Spec.Class, never from the daemon.
type Described struct {
	Resource Resource `json:"resource"`
}

// Resource is what policy needs about the target of an operation.
type Resource struct {
	Kind     string `json:"kind"`
	Name     string `json:"name,omitempty"`
	Owner    string `json:"owner,omitempty"`
	Revision int64  `json:"revision,omitempty"`
}
