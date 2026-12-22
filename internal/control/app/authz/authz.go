// Package authz is the control plane's sole Policy Decision Point (PDP).
// It evaluates policy (control/domain/policy) against a single-transaction
// snapshot of ctl.db, applies API TokenScopes intersection, handles collection
// opening, tracks temporary-grant transition times for stream/cache expiry,
// and performs in-transaction attenuation checks (AuthorizeGrantInTx).
package authz

import (
	"fmt"
	"context"
	"errors"
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
)

// Repo is the read view a decision requires: authorization revision, account
// status, groups, attributes, grants, and active role versions.
type Repo interface {
	AuthzRevision() (int64, error)
	Account(user string) (port.Account, error)
	GrantsOf(account string) ([]policy.Grant, error)
	Current(roles []string) ([]policy.Version, error)
	GroupsOf(account string) ([]string, error)
	AttrsOf(account string) (map[string]string, error)
}

// OpMetas provides the orthogonal authorization metadata of every operation.
type OpMetas interface {
	OpMetas(ctx context.Context) (map[string]policy.OpMeta, error)
}

// Policy is the control plane's sole PDP over ctl.db.
type Policy struct {
	Store     port.UnitOfWork[Repo]
	Clock     clock.Clock
	Metas     OpMetas
	LocalNode func() string
}

func (p *Policy) localNodeID() string {
	if p.LocalNode != nil {
		if id := p.LocalNode(); id != "" {
			return id
		}
	}
	return "local"
}

// canonicalNode is the execution-node identity used by policy evaluation and
// token scopes. Hub-global operations keep the request node unchanged (usually
// empty, so context.node stays missing). Node-local operations treat "",
// "local", and the current local id as the same node.
func canonicalNode(nodeID, local string, nodeLocal bool) string {
	if !nodeLocal {
		return nodeID
	}
	if local == "" {
		local = "local"
	}
	if nodeID == "" || nodeID == "local" || nodeID == local {
		return local
	}
	return nodeID
}

func canonicalNodes(nodes []string, local string) []string {
	if len(nodes) == 0 {
		return nodes
	}
	if local == "" {
		local = "local"
	}
	out := make([]string, len(nodes))
	for i, n := range nodes {
		if n == "local" {
			out[i] = local
		} else {
			out[i] = n
		}
	}
	return out
}

func (p *Policy) now() int64 {
	if p.Clock != nil {
		return p.Clock.Now().Unix()
	}
	return 0
}

// Revision returns the current authorization revision.
func (p *Policy) Revision(ctx context.Context) (int64, error) {
	var n int64
	err := p.Store.Read(ctx, func(r Repo) (err error) { n, err = r.AuthzRevision(); return })
	return n, err
}

// DecideRequest is a single authorization question evaluated by a Snapshot.
type DecideRequest struct {
	Op         api.Op
	Meta       policy.OpMeta
	Resource   policy.Resource
	NodeID     string
	NodeLocal  bool
	Collection bool
	// ItemOp optionally names the per-item read op that may open a collection.
	ItemOp   api.Op
	ItemMeta policy.OpMeta
}

// Snapshot is the immutable authorization state of one caller captured in a
// single read transaction, including the earliest upcoming grant transition.
type Snapshot struct {
	internal         string
	subject          policy.Subject
	grants           []policy.Grant
	revision         int64
	now              int64
	via              string
	nextTransitionAt int64
	tokenScopes      *module.TokenScopes
	localNodeID      string
	refused          *policy.Decision
	trace            []policy.Step
}

// Revision returns the authorization revision captured by this snapshot.
func (s Snapshot) Revision() int64 { return s.revision }

// Roles returns the active role names held by the account in this snapshot.
func (s Snapshot) Roles() []string { return slices.Clone(s.subject.Roles) }

// IsAdmin reports whether the caller is local root or holds the admin role.
func (s Snapshot) IsAdmin() bool { return s.subject.Root || s.subject.Admin() }

// NextTransitionAt returns the earliest unix timestamp (> snapshot now) at
// which any grant of this caller activates or expires (0 = none).
func (s Snapshot) NextTransitionAt() int64 { return s.nextTransitionAt }

// Snapshot reads everything a decision for c depends on in one read transaction.
func (p *Policy) Snapshot(ctx context.Context, c module.Caller) Snapshot {
	if in := c.Internal(); in != "" {
		return Snapshot{internal: in}
	}
	now := p.now()
	var metas map[string]policy.OpMeta
	if p.Metas != nil {
		var merr error
		metas, merr = p.Metas.OpMetas(ctx)
		if merr != nil {
			return Snapshot{
				refused: &policy.Decision{Rule: "builtin/deny", Detail: "authorization data unreadable", ReasonCode: policy.ReasonAuthzUnavailable},
				trace:   []policy.Step{policy.NewStep("trace.authz_unavailable")},
			}
		}
	}
	var snap Snapshot
	localNode := p.localNodeID()
	err := p.Store.Read(ctx, func(r Repo) error {
		var lerr error
		snap, lerr = loadSnapshotTx(r, c, metas, now, localNode)
		return lerr
	})
	return finishSnapshot(c.User, snap, err)
}

func finishSnapshot(user string, snap Snapshot, err error) Snapshot {
	switch {
	case errors.Is(err, errDisabled), errors.Is(err, errGone):
		why, code, step := "account "+user+" "+err.Error(), policy.ReasonAccountDisabled, "trace.account_disabled"
		if errors.Is(err, errGone) {
			code, step = policy.ReasonAccountDeleted, "trace.account_deleted"
		}
		return Snapshot{
			revision: snap.revision,
			refused:  &policy.Decision{Rule: "builtin/deny", Detail: why, ReasonCode: code, Revision: snap.revision},
			trace:    []policy.Step{policy.NewStep(step, "account", user)},
		}
	case err != nil:
		return Snapshot{
			refused: &policy.Decision{Rule: "builtin/deny", Detail: "authorization data unreadable", ReasonCode: policy.ReasonAuthzUnavailable},
			trace:   []policy.Step{policy.NewStep("trace.authz_unavailable")},
		}
	default:
		return snap
	}
}

func loadSnapshotTx(r Repo, c module.Caller, metas map[string]policy.OpMeta, now int64, localNode string) (Snapshot, error) {
	rev, err := r.AuthzRevision()
	if err != nil {
		return Snapshot{}, err
	}
	s := policy.Subject{User: c.User, Host: c.Host}
	if s.User == did.Root {
		s.Root = true
		return Snapshot{subject: s, revision: rev, now: now, via: c.Via, tokenScopes: c.TokenScopes, localNodeID: localNode}, nil
	}
	var activeGrants []policy.Grant
	var nextAt int64
	updateNext := func(ts int64) {
		if ts > now && (nextAt == 0 || ts < nextAt) {
			nextAt = ts
		}
	}
	if s.User != "" {
		a, err := r.Account(s.User)
		switch {
		case errors.Is(err, fault.NotFound):
			return Snapshot{revision: rev}, errGone
		case err != nil:
			return Snapshot{revision: rev}, err
		case a.Disabled:
			return Snapshot{revision: rev}, errDisabled
		}
		if s.Groups, err = r.GroupsOf(s.User); err != nil {
			return Snapshot{revision: rev}, err
		}
		if s.Attrs, err = r.AttrsOf(s.User); err != nil {
			return Snapshot{revision: rev}, err
		}
		held, err := r.GrantsOf(s.User)
		if err != nil {
			return Snapshot{revision: rev}, err
		}
		var activeRoles []string
		for _, g := range held {
			updateNext(g.NotBefore)
			updateNext(g.NotAfter)
			if !g.Active(now) {
				continue
			}
			if g.Source == policy.GrantRole && g.Role != "" && !slices.Contains(activeRoles, g.Role) {
				activeRoles = append(activeRoles, g.Role)
			}
		}
		slices.Sort(activeRoles)
		s.Roles = activeRoles

		versions, err := r.Current(activeRoles)
		if err != nil {
			return Snapshot{revision: rev}, err
		}
		byRole := make(map[string]policy.Version, len(versions))
		for _, v := range versions {
			byRole[v.Role] = v
		}
		for _, g := range held {
			if !g.Active(now) {
				continue
			}
			if g.Source == policy.GrantRole {
				if g.Role == policy.RoleAdmin {
					g.Rules, g.Version = policy.AdminTemplate(metas), "role/admin"
				} else if v, ok := byRole[g.Role]; ok {
					g.Rules, g.Version = v.Rules, v.Label()
				} else {
					continue
				}
			}
			g.Rules = policy.NormalizeLocalNode(g.Rules, localNode)
			activeGrants = append(activeGrants, g)
		}
	}
	return Snapshot{
		subject:          s,
		grants:           activeGrants,
		revision:         rev,
		now:              now,
		via:              c.Via,
		nextTransitionAt: nextAt,
		tokenScopes:      c.TokenScopes,
		localNodeID:      localNode,
	}, nil
}

// Decide evaluates req against this snapshot, including collection opening
// and API TokenScopes intersection.
func (s Snapshot) Decide(req DecideRequest) (policy.Decision, []policy.Step) {
	if s.internal != "" {
		return internal(s.internal, req.Op)
	}
	if s.refused != nil {
		return *s.refused, s.trace
	}
	pReq := policy.Request{
		Subject:    s.subject,
		Op:         string(req.Op),
		Meta:       req.Meta,
		Resource:   req.Resource,
		Context:    policy.Context{Now: s.now, Via: s.via, Node: canonicalNode(req.NodeID, s.localNodeID, req.NodeLocal)},
		Collection: req.Collection,
	}
	d, trace := policy.Evaluate(pReq, s.grants)
	if req.Collection && !d.Allow && d.ReasonCode != policy.ReasonDenied && req.ItemOp != "" && req.ItemOp != req.Op {
		itemReq := pReq
		itemReq.Op = string(req.ItemOp)
		itemReq.Meta = req.ItemMeta
		itemDec, itemTrace := policy.Evaluate(itemReq, s.grants)
		trace = append(trace, itemTrace...)
		if itemDec.ReasonCode == policy.ReasonDenied {
			d = itemDec
		} else if itemDec.Allow {
			d = policy.Decision{
				Allow:      true,
				Rule:       "builtin/list",
				Detail:     "list opened by " + string(req.ItemOp),
				ReasonCode: policy.ReasonRole,
				Fields:     policy.AllFields(),
			}
			trace = append(trace, policy.NewStep("trace.list_opened", "op", string(req.ItemOp)))
		}
	}
	if d.Allow && !s.tokenAllows(req) {
		d = policy.Decision{
			Allow:      false,
			Rule:       "builtin/deny",
			Detail:     "api token scope denied",
			ReasonCode: policy.ReasonDenied,
		}
		trace = append(trace, policy.NewStep("trace.token_denied", "op", string(req.Op)))
	}
	d.Revision = s.revision
	d.ExpiresAt = s.nextTransitionAt
	d.Roles = make([]string, 0, len(s.grants))
	for _, g := range s.grants {
		d.Roles = append(d.Roles, g.Label())
	}
	return d, trace
}

func (s Snapshot) tokenAllows(req DecideRequest) bool {
	if s.tokenScopes == nil {
		return true
	}
	node := canonicalNode(req.NodeID, s.localNodeID, req.NodeLocal)
	scopes := *s.tokenScopes
	scopes.Nodes = canonicalNodes(s.tokenScopes.Nodes, s.localNodeID)
	if req.Resource.Kind == policy.Service && !req.Collection && len(req.Resource.AttrSets) > 0 {
		for _, attrs := range req.Resource.AttrSets {
			if !scopes.Allows(string(req.Op), node, attrs["name"], false) {
				return false
			}
		}
		return true
	}
	service := ""
	if req.Resource.Kind == policy.Service {
		service = req.Resource.Name
	}
	if scopes.Allows(string(req.Op), node, service, req.Collection) {
		return true
	}
	if req.Collection && req.ItemOp != "" && req.ItemOp != req.Op {
		return scopes.Allows(string(req.ItemOp), node, "", true)
	}
	return false
}

// StillValid re-checks an active stream/session decision whenever either the
// authorization revision has moved OR a temporary grant transition timestamp
// has been reached. changed is true whenever re-evaluation occurred so callers
// always refresh grant.Decision (including narrowed FieldSets) even when
// authz_revision did not change.
func (p *Policy) StillValid(ctx context.Context, snap Snapshot, caller module.Caller, req DecideRequest) (Snapshot, policy.Decision, bool, error) {
	if snap.internal != "" {
		return snap, policy.Decision{Allow: true}, false, nil
	}
	now := p.now()
	expired := snap.nextTransitionAt > 0 && now >= snap.nextTransitionAt
	if !expired {
		rev, err := p.Revision(ctx)
		if err != nil {
			return snap, policy.Decision{}, false, err
		}
		if rev == snap.revision {
			return snap, policy.Decision{Allow: true, Revision: snap.revision, ExpiresAt: snap.nextTransitionAt}, false, nil
		}
	}
	nextSnap := p.Snapshot(ctx, caller)
	dec, _ := nextSnap.Decide(req)
	if !dec.Allow {
		return nextSnap, dec, true, api.ErrorText(api.CodeDenied, api.Detail("err.detail.access.permission_withdrawn", "op", fmt.Sprint(req.Op)), fmt.Sprintf("%s: the permission was withdrawn: %s", req.Op, dec.Detail))
	}
	return nextSnap, dec, true, nil
}

// AuthorizeGrantInTx validates inside the caller's write transaction that
// caller holds every permission in rules for targetWindow without escalating
// past either active grants or API TokenScopes.
func (p *Policy) AuthorizeGrantInTx(ctx context.Context, r Repo, caller module.Caller, rules []policy.Rule, targetWindow policy.Window, metas map[string]policy.OpMeta) error {
	if caller.User == did.Root {
		return nil
	}
	if metas == nil {
		return fault.User(fault.Internal, "err.detail.access.authorization_metadata_unavailable", nil, "authorization metadata unavailable")
	}
	snap, err := loadSnapshotTx(r, caller, metas, p.now(), p.localNodeID())
	if err != nil {
		return fault.User(fault.Denied, "err.detail.access.caller_cannot_delegate_v", map[string]string{"value": fmt.Sprint(err)}, "caller cannot delegate: %v", err)
	}
	held := attenuateByTokenScopes(snap.grants, snap.tokenScopes, metas, snap.localNodeID)
	targetRules := policy.NormalizeLocalNode(rules, snap.localNodeID)
	if err := policy.Covers(snap.subject, held, metas, targetRules, targetWindow, caller.Via); err != nil {
		return fault.User(fault.Denied, "err.detail.access.cannot_delegate", map[string]string{"detail": err.Error()}, "%v", err)
	}
	return nil
}

// attenuateByTokenScopes restricts held allow rules to those permitted by ts.
// Deny rules are always preserved in full so a token can never escape a deny.
func attenuateByTokenScopes(held []policy.Grant, ts *module.TokenScopes, metas map[string]policy.OpMeta, localNode string) []policy.Grant {
	if ts == nil {
		return held
	}
	out := make([]policy.Grant, 0, len(held))
	for _, g := range held {
		var rules []policy.Rule
		for _, ru := range g.Rules {
			if ru.Effect == policy.EffectDeny {
				rules = append(rules, ru)
				continue
			}
			var allowedOps []string
			for _, pat := range ru.Ops {
				if len(ts.Ops) == 0 || (policy.Rule{Ops: ts.Ops}).CoversOp(pat) {
					allowedOps = append(allowedOps, pat)
					continue
				}
				// Expand wildcard against metas to retain the intersection.
				for op, m := range metas {
					if m.Delegable() && !m.ExplicitOnly && (policy.Rule{Ops: []string{pat}}).CoversOp(op) && (policy.Rule{Ops: ts.Ops}).CoversOp(op) {
						allowedOps = append(allowedOps, op)
					}
				}
			}
			if len(allowedOps) == 0 {
				continue
			}
			nr := ru
			nr.Ops = allowedOps
			if len(ts.Nodes) > 0 {
				nr.When = append(slices.Clone(nr.When), policy.InStr("context.node", canonicalNodes(ts.Nodes, localNode)...))
			}
			if len(ts.Services) > 0 {
				nr.When = append(slices.Clone(nr.When), policy.InStr("resource.name", ts.Services...))
			}
			rules = append(rules, nr)
		}
		if len(rules) > 0 {
			ng := g
			ng.Rules = rules
			out = append(out, ng)
		}
	}
	return out
}

// Summary returns the caller's currently active role names and admin status
// directly from the PDP snapshot (no Caller.Roles dual-tracking).
func (p *Policy) Summary(ctx context.Context, caller module.Caller) (roles []string, admin bool, err error) {
	snap := p.Snapshot(ctx, caller)
	if snap.refused != nil {
		switch snap.refused.ReasonCode {
		case policy.ReasonAccountDisabled:
			return nil, false, fault.User(fault.Denied, "err.detail.identity.account_disabled", map[string]string{"name": caller.User}, "account %s is disabled", caller.User)
		case policy.ReasonAccountDeleted:
			return nil, false, fault.User(fault.Denied, "err.detail.identity.account_deleted", map[string]string{"name": caller.User}, "account %s no longer exists", caller.User)
		default:
			return nil, false, fault.User(fault.Denied, "err.detail.access.authz_unavailable", nil, "authorization data unreadable")
		}
	}
	return snap.Roles(), snap.IsAdmin(), nil
}

var (
	errDisabled = errors.New("is disabled")
	errGone     = errors.New("no longer exists")
)

var internalOps = map[string]struct {
	op   api.Op
	code string
}{
	module.RenewPrincipal:     {api.OpCertRenew, policy.ReasonAutoRenew},
	module.ReconcilePrincipal: {api.OpReconcileCorrect, policy.ReasonAutoCorrect},
	module.RotationPrincipal:  {api.OpServiceRedeliver, policy.ReasonSecretRotated},
	module.DiscoveryPrincipal: {api.OpServiceDiscoverySync, policy.ReasonAutoDiscover},
}

func internal(principal string, op api.Op) (policy.Decision, []policy.Step) {
	if principal == module.NodeTunnelPrincipal {
		why := principal + " runs " + string(op)
		return policy.Decision{Allow: true, Rule: "internal/" + principal, Detail: why, ReasonCode: policy.ReasonRole, Roles: []string{}, Fields: policy.AllFields()}, []policy.Step{policy.NewStep("trace.internal_allowed", "principal", principal, "op", string(op))}
	}
	if a, ok := internalOps[principal]; ok && a.op == op {
		why := principal + " runs " + string(op)
		return policy.Decision{Allow: true, Rule: "internal/" + principal, Detail: why, ReasonCode: a.code, Roles: []string{}, Fields: policy.AllFields()}, []policy.Step{policy.NewStep("trace.internal_allowed", "principal", principal, "op", string(op))}
	}
	why := principal + " may not run " + string(op)
	return policy.Decision{Rule: "builtin/deny", Detail: why, ReasonCode: policy.ReasonInternalOp, Roles: []string{}}, []policy.Step{policy.NewStep("trace.internal_refused", "principal", principal, "op", string(op))}
}
