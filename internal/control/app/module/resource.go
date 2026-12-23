package module

import (
	"maps"
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// Resource kinds in AirCLI-CTL.
const (
	None          = "none"
	Service       = "service"
	HostUser      = "host_user"
	Group         = "group"
	SSHKey        = "sshkey"
	Notification  = "notification"
	Secret        = "secret"
	Account       = "account"
	System        = "system"
	Setting       = "setting"
	Session       = "session"
	Site          = "site"
	Cert          = "cert"
	ChannelCert   = "channel_cert"
	RemoteCLICert = "remote_cli_cert"
	Node          = "node"
)

// Resource is the authorization target of a control-plane request, carrying
// AirCLI-CTL's own kind/id/owner identity, optimistic-concurrency Revision,
// and attribute state snapshot(s) with no dependency on any policy engine.
type Resource struct {
	Type     string
	ID       string
	Owner    string
	Revision int64
	States   []map[string]string
}

// EmptyResource returns a resource representing no specific target.
func EmptyResource() Resource {
	return Resource{Type: None}
}

// SystemResourceValue returns a host/system-wide resource with bound kind/type attributes.
func SystemResourceValue() Resource {
	return Resource{
		Type:   System,
		States: []map[string]string{{"kind": System, "type": System}},
	}
}

// KindResource returns an unnamed resource representing a whole kind.
func KindResource(kind string) Resource {
	if kind == "" || kind == None {
		return EmptyResource()
	}
	return Resource{
		Type:   kind,
		States: []map[string]string{{"kind": kind, "type": kind}},
	}
}

// NamedResource returns a resource with bound kind/type and name/id attributes.
func NamedResource(kind, name string) Resource {
	attrs := make(map[string]string, 4)
	if kind != "" && kind != None {
		attrs["kind"] = kind
		attrs["type"] = kind
	}
	if name != "" {
		attrs["name"] = name
		attrs["id"] = name
	}
	var states []map[string]string
	if len(attrs) > 0 {
		states = []map[string]string{attrs}
	}
	return Resource{
		Type:   kind,
		ID:     name,
		States: states,
	}
}

// OwnedResource returns a resource owned by an account.
func OwnedResource(kind, name, owner string) Resource {
	r := NamedResource(kind, name)
	r.Owner = owner
	if owner != "" {
		if len(r.States) == 0 {
			r.States = []map[string]string{{"owner": owner}}
		} else {
			if r.States[0] == nil {
				r.States[0] = map[string]string{}
			}
			r.States[0]["owner"] = owner
		}
	}
	return r
}

// WithAttrs returns a named resource whose States are populated from attrSets
// (cloned with kind/type/name/id defaults merged in).
func WithAttrs(kind, name string, attrSets ...map[string]string) Resource {
	r := NamedResource(kind, name)
	if len(attrSets) == 0 {
		return r
	}
	cloned := make([]map[string]string, 0, len(attrSets))
	for _, src := range attrSets {
		m := make(map[string]string, len(src)+4)
		if kind != "" && kind != None {
			m["kind"] = kind
			m["type"] = kind
		}
		if name != "" {
			m["name"] = name
			m["id"] = name
		}
		maps.Copy(m, src)
		cloned = append(cloned, m)
	}
	r.SetStates(cloned...)
	return r
}

// SetStates replaces r's attribute state snapshot(s).
func (r *Resource) SetStates(attrSets ...map[string]string) {
	if len(attrSets) == 0 {
		r.States = nil
		return
	}
	r.States = make([]map[string]string, len(attrSets))
	copy(r.States, attrSets)
}

// AppendState adds an additional state snapshot to r.
func (r *Resource) AppendState(attrs map[string]string) {
	r.States = append(r.States, attrs)
}

// StateAttrs returns the string attribute maps across r's state(s).
func (r Resource) StateAttrs() []map[string]string {
	if len(r.States) == 0 {
		return nil
	}
	return r.States
}

// BindServiceAttrs copies service facts onto r. Service is the current service
// facts, Proposed is the proposed state on create/update, and Services is the
// set of all touched services on a multi-service op (reconcile).
func (r *Resource) BindServiceAttrs(service, proposed map[string]string, services []map[string]string) {
	cloneWithDefaults := func(src map[string]string) map[string]string {
		m := make(map[string]string, len(src)+4)
		if r.Type != "" && r.Type != None {
			m["kind"] = r.Type
			m["type"] = r.Type
		}
		if r.ID != "" {
			m["name"] = r.ID
			m["id"] = r.ID
		}
		if r.Owner != "" {
			m["owner"] = r.Owner
		}
		maps.Copy(m, src)
		if n := m["name"]; n != "" && m["id"] == "" {
			m["id"] = n
		}
		return m
	}
	switch {
	case len(services) > 0:
		cloned := make([]map[string]string, 0, len(services))
		for _, s := range services {
			cloned = append(cloned, cloneWithDefaults(s))
		}
		r.SetStates(cloned...)
	case len(service) > 0 && len(proposed) > 0:
		r.SetStates(cloneWithDefaults(service), cloneWithDefaults(proposed))
	case len(service) > 0:
		r.SetStates(cloneWithDefaults(service))
	case len(proposed) > 0:
		r.SetStates(cloneWithDefaults(proposed))
	}
}

// Target returns the audit target string ("<kind>:<name>", "<kind>", or "").
func (r Resource) Target() string {
	if r.Type == "" || r.Type == None {
		return ""
	}
	if r.ID == "" {
		return r.Type
	}
	return r.Type + ":" + r.ID
}

// Decision is the control-plane authorization outcome produced by the PDP
// (control/app/authz) and carried into audit logs, API responses, and handlers.
type Decision struct {
	Allow      bool
	Rule       string
	Detail     string
	ReasonCode string
	Roles      []string
	Revision   int64
	// ExpiresAt is the earliest future unix second at which this single
	// decision can no longer be reused safely while policy content is
	// unchanged (0 = no time bound). It is not the snapshot-level
	// NextTransitionAt used by capability refresh.
	ExpiresAt int64
	Fields    api.FieldSet
}

// CloneRoles returns a copy of d.Roles.
func (d Decision) CloneRoles() []string { return slices.Clone(d.Roles) }
