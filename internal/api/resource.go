package api

import (
	"encoding/json"
	"fmt"
	"strings"
)

// ResourceKind is the kind of thing an operation acts on, as the policy
// decides it (the domains' resource kinds carry the same names).
type ResourceKind string

// Resource kinds.
const (
	ResourceNone          ResourceKind = "none"
	ResourceSystem        ResourceKind = "system"
	ResourceService       ResourceKind = "service"
	ResourceHostUser      ResourceKind = "host_user"
	ResourceGroup         ResourceKind = "group"
	ResourceSSHKey        ResourceKind = "sshkey"
	ResourceNotification  ResourceKind = "notification"
	ResourceSecret        ResourceKind = "secret"
	ResourceAccount       ResourceKind = "account"
	ResourceSetting       ResourceKind = "setting"
	ResourceSession       ResourceKind = "session"
	ResourceSite          ResourceKind = "site"            // a gateway site, by name
	ResourceCert          ResourceKind = "cert"            // a site certificate, by name
	ResourceChannelCert   ResourceKind = "channel_cert"    // an internal channel certificate, by link
	ResourceRemoteCLICert ResourceKind = "remote_cli_cert" // a remote CLI certificate, by remote host
	ResourceNode          ResourceKind = "node"            // a managed node, by id
)

// Target is what an operation acts on: the kind of resource and the
// params field that names it (a dotted path into nested params; empty
// when the operation names none: the system as a whole, or the caller's
// own resource). The zero Target is an operation about nothing in
// particular (kind none); its definitions load NoResource and nothing
// else does.
type Target struct {
	Kind  ResourceKind
	Field string
}

// Of is the target's kind (none for the zero Target).
func (t Target) Of() ResourceKind {
	if t.Kind == "" {
		return ResourceNone
	}
	return t.Kind
}

// Params returns the params of op naming resource in the target's field:
// zero params for an empty resource; AIR-INVALID for a resource of an
// operation that names none.
func (s Spec) Params(op Op, resource string) (any, error) {
	params := s.New()
	if resource == "" {
		return params, nil
	}
	if s.Resource.Field == "" {
		return nil, ErrorText(CodeInvalid, Detail("err.detail.host.no_resource", "op", string(op)), fmt.Sprintf("%s names no resource", op))
	}
	path := strings.Split(s.Resource.Field, ".")
	var v any = resource
	for i := len(path) - 1; i >= 0; i-- {
		v = map[string]any{path[i]: v}
	}
	b, _ := json.Marshal(v)
	if err := json.Unmarshal(b, params); err != nil {
		return nil, ErrorText(CodeInvalid, Detail("err.detail.host.bad_resource", "op", string(op), "resource", resource), fmt.Sprintf("%s: resource %q: %v", op, resource, err))
	}
	return params, nil
}
