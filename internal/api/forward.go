package api

import "encoding/json"

// The CTL service authorizes every request of an account (refactor-plan
// T-08); the daemon only checks that a request comes over the
// authenticated link (ctl-link) or from local root (local-root). The CTL
// service decides in two steps: access.describe asks the daemon for the
// facts policy needs about the target of an operation it does not own,
// then the request is forwarded carrying Acting: who the account is and
// the grant the CTL service decided on. The daemon runs the handler with
// that grant; a write whose target changed since describe fails the
// revision check (AIR-CONFLICT).

// OpAccessDescribe reports the facts policy needs about the target of an
// operation (the CTL service's link only).
const OpAccessDescribe Op = "access.describe"

// OpAccessClasses lists the policy class of every daemon operation (the
// CTL service's link and local root only): the CTL service checks which
// operations a permission may name.
const OpAccessClasses Op = "access.classes"

// ClassesResult maps each daemon operation to its policy class name.
type ClassesResult struct {
	Classes map[string]string `json:"classes"`
}

// Acting is the account a forwarded request runs for and the grant the
// CTL service decided on. Only the CTL service's link may send one.
type Acting struct {
	// User is the account; UID its host uid (0 when unbound), for the
	// journal and the audit record.
	User string `json:"user"`
	UID  uint32 `json:"uid,omitempty"`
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

// Grant is the CTL service's decision on a forwarded request.
type Grant struct {
	Rule   string `json:"rule"`
	Reason string `json:"reason"`
	Scope  string `json:"scope"`
	// Revision is the target's revision access.describe reported: the
	// daemon refuses a write when the target has changed since.
	Revision int64 `json:"revision,omitempty"`
}

// DescribeParams names the operation and its params; Acting on the
// request is the account the facts are for (ownership).
type DescribeParams struct {
	Op     Op              `json:"op"`
	Params json.RawMessage `json:"params"`
}

// Described is the answer to access.describe: the built-in class of the
// operation and the facts of its target.
type Described struct {
	Class    string   `json:"class"`
	Resource Resource `json:"resource"`
}

// Resource is what policy needs about the target of an operation.
type Resource struct {
	Kind      string         `json:"kind"`
	Name      string         `json:"name,omitempty"`
	Owner     string         `json:"owner,omitempty"`
	HostOwner string         `json:"host_owner,omitempty"`
	Service   *ServiceFacts  `json:"service,omitempty"`
	Proposed  *ServiceFacts  `json:"proposed,omitempty"`
	Services  []ServiceFacts `json:"services,omitempty"`
	Revision  int64          `json:"revision,omitempty"`
}

// ServiceFacts are the facts of a service a permission selects on.
type ServiceFacts struct {
	Name      string   `json:"name"`
	Kind      string   `json:"kind"`
	Origin    string   `json:"origin"`
	Backend   string   `json:"backend"`
	RunUser   string   `json:"run_user,omitempty"`
	RunGroup  string   `json:"run_group,omitempty"`
	Hardening string   `json:"hardening,omitempty"`
	Approvals []string `json:"approvals,omitempty"`
	Plain     bool     `json:"plain"`
	Revision  int64    `json:"revision,omitempty"`
}
