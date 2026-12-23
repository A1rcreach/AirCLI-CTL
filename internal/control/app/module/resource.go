package module

import (
	"maps"
	"slices"

	"github.com/A1rcreach/air-kit/go/authz"
	"github.com/A1rcreach/air-kit/go/authz/schema"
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

// Resource is the authorization target of a control-plane request, combining
// air-kit's generic authz.Resource with AirCLI-CTL's optimistic-concurrency
// Revision counter.
type Resource struct {
	authz.Resource
	Revision int64
}

// EmptyResource returns a resource representing no specific target.
func EmptyResource() Resource {
	return Resource{Resource: authz.Resource{Type: None}}
}

// SystemResourceValue returns a host/system-wide resource with bound kind/type attributes.
func SystemResourceValue() Resource {
	return Resource{
		Resource: authz.Resource{
			Type:  System,
			State: authz.State{Attrs: map[string]string{"kind": System, "type": System}},
		},
	}
}

// KindResource returns an unnamed resource representing a whole kind.
func KindResource(kind string) Resource {
	if kind == "" || kind == None {
		return EmptyResource()
	}
	return Resource{
		Resource: authz.Resource{
			Type:  kind,
			State: authz.State{Attrs: map[string]string{"kind": kind, "type": kind}},
		},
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
	var st authz.State
	if len(attrs) > 0 {
		st = authz.State{Attrs: attrs}
	}
	return Resource{
		Resource: authz.Resource{
			Type:  kind,
			ID:    name,
			State: st,
		},
	}
}

// OwnedResource returns a resource owned by an account.
func OwnedResource(kind, name, owner string) Resource {
	r := NamedResource(kind, name)
	r.Owner = owner
	if owner != "" {
		if r.Attrs == nil {
			r.Attrs = map[string]string{}
		}
		r.Attrs["owner"] = owner
	}
	return r
}

// WithAttrs returns a named resource whose State / States are populated from
// attrSets (cloned with kind/type/name/id defaults merged in).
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

// SetStates replaces r's attribute state(s), keeping State and States mutually
// exclusive: 0 sets clears both, 1 set uses embedded State, 2+ sets use States.
func (r *Resource) SetStates(attrSets ...map[string]string) {
	r.State = authz.State{}
	r.States = nil
	switch len(attrSets) {
	case 0:
		return
	case 1:
		r.State = authz.State{Attrs: attrSets[0]}
	default:
		r.States = make([]authz.State, len(attrSets))
		for i, a := range attrSets {
			r.States[i] = authz.State{Attrs: a}
		}
	}
}

// AppendState adds an additional state snapshot to r, promoting a single State
// into States so State and States are never simultaneously populated.
func (r *Resource) AppendState(attrs map[string]string) {
	if len(r.States) == 0 {
		if r.State.IsEmpty() {
			r.State = authz.State{Attrs: attrs}
			return
		}
		r.States = []authz.State{r.State, {Attrs: attrs}}
		r.State = authz.State{}
		return
	}
	r.States = append(r.States, authz.State{Attrs: attrs})
}

// StateAttrs returns the string attribute maps across r's state(s).
func (r Resource) StateAttrs() []map[string]string {
	if len(r.States) > 0 {
		out := make([]map[string]string, len(r.States))
		for i, s := range r.States {
			out[i] = s.Attrs
		}
		return out
	}
	if !r.State.IsEmpty() {
		return []map[string]string{r.State.Attrs}
	}
	return nil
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
	// ExpiresAt is the decision-level ValidUntil from air-kit: the earliest
	// future unix second at which this single decision can no longer be reused
	// safely while policy content is unchanged (0 = no time bound). It is not
	// the snapshot-level NextTransitionAt used by capability refresh.
	ExpiresAt int64
	Fields    schema.FieldSet
}

// CloneRoles returns a copy of d.Roles.
func (d Decision) CloneRoles() []string { return slices.Clone(d.Roles) }
