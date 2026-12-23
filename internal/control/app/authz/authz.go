// Package authz is the control plane's sole Policy Decision Point (PDP) and
// the sole anti-corruption layer over github.com/A1rcreach/air-kit/go/authz.
//
// No other package in AirCLI-CTL may import air-kit/go/authz*. Every caller
// speaks AirCLI-CTL's own types (api.OpMeta, api.FieldSet, module.Resource,
// control/domain/policy.Rule); this package translates at the boundary.
package authz

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"

	kitauthz "github.com/A1rcreach/air-kit/go/authz"
	"github.com/A1rcreach/air-kit/go/authz/audit"
	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/spi"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
	dpol "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
)

// Repo is the read view a decision requires: authorization revision, account
// status, groups, attributes, grants, and active role versions.
type Repo interface {
	AuthzRevision() (int64, error)
	Account(user string) (port.Account, error)
	GrantsOf(account string) ([]port.AccessGrant, error)
	Current(roles []string) ([]port.RoleVersion, error)
	GroupsOf(account string) ([]string, error)
	AttrsOf(account string) (map[string]string, error)
}

// OpMetas provides the orthogonal authorization metadata of every operation.
type OpMetas interface {
	OpMetas(ctx context.Context) (map[string]api.OpMeta, error)
}

// PDP is the control plane's sole Policy Decision Point over ctl.db, backed by
// a singleton immutable air-kit/go/authz.Engine initialized once via Init or
// lazy sync.Once.
type PDP struct {
	Store     port.UnitOfWork[Repo]
	Clock     clock.Clock
	Metas     OpMetas
	Fields    func() map[string][]string
	LocalNode func() string

	once    sync.Once
	eng     *kitauthz.Engine
	metas   map[string]schema.ActionMeta
	initErr error
}

func (p *PDP) localNodeID() string {
	if p.LocalNode != nil {
		if id := p.LocalNode(); id != "" {
			return id
		}
	}
	return "local"
}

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

// Init eagerly compiles and caches the schema.Registry and immutable
// air-kit/go/authz.Engine. Safe to call during startup; if omitted (e.g. in
// unit tests), ensureInit compiles once lazily on first use.
func (p *PDP) Init(ctx context.Context) error {
	_, _, err := p.ensureInit(ctx)
	return err
}

func (p *PDP) ensureInit(ctx context.Context) (*kitauthz.Engine, map[string]schema.ActionMeta, error) {
	p.once.Do(func() {
		rawMetas, err := p.loadMetas(ctx)
		if err != nil {
			p.initErr = err
			return
		}
		metas, ok := toKitMetas(rawMetas)
		if !ok {
			p.initErr = fault.User(fault.Internal, "err.detail.access.authorization_metadata_unavailable", nil, "invalid authorization metadata")
			return
		}
		eng, err := p.buildEngine(metas)
		if err != nil {
			p.initErr = err
			return
		}
		p.metas = metas
		p.eng = eng
	})
	return p.eng, p.metas, p.initErr
}

func (p *PDP) buildEngine(metas map[string]schema.ActionMeta) (*kitauthz.Engine, error) {
	var fields map[string][]string
	if p.Fields != nil {
		fields = p.Fields()
	}
	reg, err := buildRegistry(metas, fields)
	if err != nil {
		return nil, err
	}
	opts := []kitauthz.Option{
		kitauthz.WithSingleTenant(),
		kitauthz.WithRegistry(reg),
		kitauthz.WithTransactor(&uowTransactor{
			store:     p.Store,
			metas:     metas,
			localNode: p.localNodeID,
		}),
		kitauthz.WithCheckOptions(condCheckOpts),
		kitauthz.WithInternalPrincipal(module.RenewPrincipal, string(api.OpCertRenew)),
		kitauthz.WithInternalPrincipal(module.ReconcilePrincipal, string(api.OpReconcileCorrect)),
		kitauthz.WithInternalPrincipal(module.RotationPrincipal, string(api.OpServiceRedeliver)),
		kitauthz.WithInternalPrincipal(module.DiscoveryPrincipal, string(api.OpServiceDiscoverySync)),
	}
	if p.Clock != nil {
		opts = append(opts, kitauthz.WithClock(p.Clock))
	}
	return kitauthz.New(opts...)
}

func (p *PDP) loadMetas(ctx context.Context) (map[string]api.OpMeta, error) {
	if p.Metas == nil {
		return nil, nil
	}
	return p.Metas.OpMetas(ctx)
}

// Revision returns the current authorization revision from the backing store.
func (p *PDP) Revision(ctx context.Context) (int64, error) {
	var n int64
	err := p.Store.Read(ctx, func(r Repo) (err error) { n, err = r.AuthzRevision(); return })
	return n, err
}

// DecideRequest is a single authorization question evaluated by a Snapshot.
type DecideRequest struct {
	Op         api.Op
	Meta       api.OpMeta
	Resource   module.Resource
	NodeID     string
	NodeLocal  bool
	Collection bool
	// ItemOp optionally names the per-item read op that may open a collection.
	ItemOp   api.Op
	ItemMeta api.OpMeta
}

// Snapshot is the immutable authorization state of one caller captured in a
// single read transaction by the underlying policy engine.
type Snapshot struct {
	engine      *kitauthz.Engine
	inner       *kitauthz.Snapshot
	caller      module.Caller
	localNodeID string
	metas       map[string]schema.ActionMeta
	loadErr     bool
}

// Valid reports whether this snapshot was successfully loaded and can evaluate
// decisions.
func (s Snapshot) Valid() bool { return !s.loadErr && s.inner != nil }

// Revision returns the authorization revision captured by this snapshot.
func (s Snapshot) Revision() int64 { return s.inner.Revision() }

// Roles returns the active role names held by the account in this snapshot.
func (s Snapshot) Roles() []string { return s.inner.Roles() }

// IsAdmin reports whether the caller is local root or holds the admin role.
func (s Snapshot) IsAdmin() bool {
	return s.inner.BreakGlass() || slices.Contains(s.inner.Roles(), port.RoleAdmin)
}

// NextTransitionAt returns the earliest unix timestamp (> snapshot now) at
// which any grant of this caller activates or expires (0 = none).
func (s Snapshot) NextTransitionAt() int64 { return s.inner.NextTransitionAt() }

// Snapshot reads everything a decision for c depends on in one read transaction.
func (p *PDP) Snapshot(ctx context.Context, c module.Caller) Snapshot {
	localNode := p.localNodeID()
	eng, metas, err := p.ensureInit(ctx)
	if err != nil {
		return Snapshot{caller: c, localNodeID: localNode, loadErr: true}
	}
	subj := toKitSubject(c, localNode)
	inner := eng.Snapshot(ctx, subj)
	return Snapshot{
		engine:      eng,
		inner:       inner,
		caller:      c,
		localNodeID: localNode,
		metas:       metas,
	}
}

func toKitSubject(c module.Caller, localNode string) kitauthz.Subject {
	if in := c.Internal(); in != "" {
		return kitauthz.Subject{ID: in, Internal: in}
	}
	subj := kitauthz.Subject{
		ID:         c.User,
		BreakGlass: c.User == did.Root,
	}
	if c.TokenScopes != nil {
		att := spi.Attenuation{
			Name:    "api_token",
			Actions: slices.Clone(c.TokenScopes.Ops),
		}
		if len(c.TokenScopes.Nodes) > 0 {
			att.When = append(att.When, expr.In("context.node", canonicalNodes(c.TokenScopes.Nodes, localNode)...))
		}
		if len(c.TokenScopes.Services) > 0 {
			att.When = append(att.When,
				expr.Eq("resource.kind", module.Service),
				expr.In("resource.name", c.TokenScopes.Services...),
			)
		}
		subj.Attenuations = []spi.Attenuation{att}
	}
	return subj
}

// nodeScopeBlocked fails closed when a node-scoped token targets an op with no
// execution node, except when Collection is true and the PEP will filter each
// returned item against context.node via the same PDP snapshot.
func (s Snapshot) nodeScopeBlocked(req DecideRequest) bool {
	if s.caller.TokenScopes == nil || len(s.caller.TokenScopes.Nodes) == 0 {
		return false
	}
	if req.Collection {
		return false
	}
	return canonicalNode(req.NodeID, s.localNodeID, req.NodeLocal) == ""
}

func (s Snapshot) toKitRequest(req DecideRequest) kitauthz.Request {
	node := canonicalNode(req.NodeID, s.localNodeID, req.NodeLocal)
	var attrs map[string]string
	if s.caller.Via != "" || node != "" {
		attrs = make(map[string]string, 2)
		if s.caller.Via != "" {
			attrs["via"] = s.caller.Via
		}
		if node != "" {
			attrs["node"] = node
		}
	}
	return kitauthz.Request{
		Action:     string(req.Op),
		Resource:   toKitResource(req.Resource),
		Context:    kitauthz.Context{Attrs: attrs},
		Collection: req.Collection,
		ItemAction: string(req.ItemOp),
	}
}

// Decide evaluates req against this immutable snapshot on the hot path
// (zero trace allocations).
func (s Snapshot) Decide(req DecideRequest) module.Decision {
	if s.loadErr || s.inner == nil {
		return module.Decision{
			Rule:       "builtin/deny",
			Detail:     "authorization data unreadable",
			ReasonCode: ReasonAuthzUnavailable,
		}
	}
	// Hub-global non-collection ops have empty node: a node-scoped token must fail closed.
	if s.nodeScopeBlocked(req) {
		return s.tokenDeniedDecision()
	}
	kitReq := s.toKitRequest(req)
	dec := s.inner.Decide(context.Background(), kitReq)
	return s.mapDecision(req, dec)
}

// Explain evaluates req against this immutable snapshot and returns the full
// structured trace translated into AirCLI-CTL api.Text steps.
func (s Snapshot) Explain(req DecideRequest) (module.Decision, []api.Text) {
	if s.loadErr || s.inner == nil {
		return module.Decision{
			Rule:       "builtin/deny",
			Detail:     "authorization data unreadable",
			ReasonCode: ReasonAuthzUnavailable,
		}, []api.Text{{Key: "trace.authz_unavailable"}}
	}
	if s.nodeScopeBlocked(req) {
		return s.tokenDeniedDecision(), []api.Text{{Key: "trace.token_denied", Args: map[string]string{"op": string(req.Op)}}}
	}
	kitReq := s.toKitRequest(req)
	dec, trace := s.inner.Explain(context.Background(), kitReq)
	return s.mapDecision(req, dec), mapTrace(trace, s.caller)
}

func (s Snapshot) tokenDeniedDecision() module.Decision {
	roles := s.inner.GrantIDs()
	if roles == nil {
		roles = []string{}
	}
	return module.Decision{
		Allow:      false,
		Rule:       "builtin/deny",
		Detail:     "api token scope denied",
		ReasonCode: ReasonDenied,
		Roles:      roles,
		Revision:   s.inner.Revision(),
	}
}

func (s Snapshot) mapDecision(req DecideRequest, dec kitauthz.Decision) module.Decision {
	roles := s.inner.GrantIDs()
	if roles == nil {
		roles = []string{}
	}
	out := module.Decision{
		Allow:     dec.Allowed,
		Detail:    dec.Detail,
		Roles:     roles,
		Revision:  dec.Revision,
		ExpiresAt: dec.ValidUntil,
		Fields:    fromKitFieldSet(dec.Fields),
	}
	switch dec.Reason {
	case audit.ReasonAnonymousAllowed:
		out.Rule = "builtin/anonymous"
		out.ReasonCode = ReasonAnonymous
	case audit.ReasonSelfAllowed:
		out.Rule = "builtin/self"
		out.ReasonCode = ReasonSelf
	case audit.ReasonBreakGlass:
		out.Rule = "builtin/root"
		out.ReasonCode = ReasonAdmin
	case audit.ReasonInternalAllowed:
		in := s.caller.Internal()
		out.Rule = "internal/" + in
		out.ReasonCode = internalReasonCode(in)
		out.Roles = []string{}
	case audit.ReasonRelationAllowed:
		out.Rule = "builtin/owner"
		out.ReasonCode = ReasonOwner
	case audit.ReasonAllowed:
		out.Rule = dec.GrantID
		if out.Rule == "" {
			out.Rule = "builtin/role"
		}
		if dec.GrantID == "role/admin" {
			out.ReasonCode = ReasonAdmin
		} else {
			out.ReasonCode = ReasonRole
		}
	case audit.ReasonExplicitDeny:
		out.Rule = dec.GrantID
		if out.Rule == "" {
			out.Rule = "builtin/deny"
		}
		out.ReasonCode = ReasonDenied
	case audit.ReasonAttenuationDenied:
		out.Rule = "builtin/deny"
		out.Detail = "api token scope denied"
		out.ReasonCode = ReasonDenied
	case audit.ReasonUnknownAction:
		out.Rule = "builtin/deny"
		out.ReasonCode = ReasonUnknownOp
	case audit.ReasonUnauthenticated:
		out.Rule = "builtin/deny"
		out.ReasonCode = ReasonNoAccount
	case audit.ReasonAccountDisabled:
		out.Rule = "builtin/deny"
		out.ReasonCode = ReasonAccountDisabled
	case audit.ReasonAccountDeleted:
		out.Rule = "builtin/deny"
		out.ReasonCode = ReasonAccountDeleted
	case audit.ReasonAuthzUnavailable:
		out.Rule = "builtin/deny"
		out.ReasonCode = ReasonAuthzUnavailable
	default:
		out.Rule = "builtin/deny"
		out.ReasonCode = s.classifyImplicitDeny(req)
	}
	return out
}

func (s Snapshot) classifyImplicitDeny(req DecideRequest) string {
	if s.caller.Internal() != "" {
		return ReasonInternalOp
	}
	mode := req.Meta.Mode
	allowsOwner := req.Meta.AllowsRelation("owner")
	if m, ok := s.metas[string(req.Op)]; ok {
		mode = m.Mode.String()
		allowsOwner = m.AllowsRelation("owner")
	}
	if mode == api.ModeInternal {
		return ReasonInternalOnly
	}
	if allowsOwner && req.Resource.Owner != "" && req.Resource.Owner != s.caller.User && len(s.inner.GrantIDs()) == 0 {
		return ReasonNotOwner
	}
	if len(s.inner.GrantIDs()) == 0 {
		return ReasonNoRole
	}
	return ReasonNoRule
}

func internalReasonCode(principal string) string {
	switch principal {
	case module.RenewPrincipal:
		return ReasonAutoRenew
	case module.ReconcilePrincipal:
		return ReasonAutoCorrect
	case module.RotationPrincipal:
		return ReasonSecretRotated
	case module.DiscoveryPrincipal:
		return ReasonAutoDiscover
	default:
		return ReasonInternalOp
	}
}

func mapTrace(trace audit.DecisionTrace, caller module.Caller) []api.Text {
	out := make([]api.Text, 0, len(trace.Steps))
	for _, st := range trace.Steps {
		switch {
		case st.Code == audit.ReasonAccountDisabled:
			out = append(out, api.Text{Key: "trace.account_disabled", Args: map[string]string{"account": caller.User}})
		case st.Code == audit.ReasonAccountDeleted:
			out = append(out, api.Text{Key: "trace.account_deleted", Args: map[string]string{"account": caller.User}})
		case st.Code == audit.ReasonAuthzUnavailable:
			out = append(out, api.Text{Key: "trace.authz_unavailable"})
		case st.Code == audit.ReasonBreakGlass:
			out = append(out, api.Text{Key: "trace.admin"})
		case st.Code == audit.ReasonSelfAllowed:
			out = append(out, api.Text{Key: "trace.self", Args: map[string]string{"account": caller.User}})
		case st.Code == audit.ReasonRelationAllowed:
			out = append(out, api.Text{Key: "trace.owner", Args: map[string]string{"owner": caller.User}})
		case st.Code == audit.ReasonUnauthenticated:
			out = append(out, api.Text{Key: "trace.no_account"})
		case st.Code == audit.ReasonUnknownAction:
			out = append(out, api.Text{Key: "trace.unknown_op", Args: map[string]string{"op": trace.Action}})
		case st.Code == audit.ReasonAttenuationDenied:
			out = append(out, api.Text{Key: "trace.token_denied", Args: map[string]string{"op": trace.Action}})
		case st.Code == audit.ReasonInternalAllowed:
			out = append(out, api.Text{Key: "trace.internal_allowed", Args: map[string]string{"principal": caller.Internal(), "op": trace.Action}})
		case st.Code == audit.ReasonImplicitDeny && caller.Internal() != "":
			out = append(out, api.Text{Key: "trace.internal_refused", Args: map[string]string{"principal": caller.Internal(), "op": trace.Action}})
		case st.Kind == audit.StepRule && st.Matched:
			out = append(out, api.Text{Key: "trace.rule_matches", Args: map[string]string{"version": st.GrantID, "rule": fmt.Sprint(st.RuleIndex + 1)}})
		case st.Kind == audit.StepDecision && st.Code == audit.ReasonImplicitDeny:
			out = append(out, api.Text{Key: "reason." + ReasonNoRule, Args: map[string]string{"detail": st.Detail}})
		}
	}
	return out
}

// StillValid re-checks an active stream/session decision via the engine's O(1)
// revision/transition fast path. changed is true whenever re-evaluation rebuilt
// the snapshot or withdrew authorization.
func (p *PDP) StillValid(ctx context.Context, snap Snapshot, req DecideRequest) (Snapshot, module.Decision, bool, error) {
	if snap.loadErr || snap.engine == nil || snap.inner == nil {
		return snap, module.Decision{Rule: "builtin/deny", Detail: "authorization data unreadable", ReasonCode: ReasonAuthzUnavailable}, true,
			api.ErrorText(api.CodeDenied, api.Detail("err.detail.access.permission_withdrawn", "op", fmt.Sprint(req.Op)), fmt.Sprintf("%s: the permission was withdrawn: authorization data unreadable", req.Op))
	}
	if snap.nodeScopeBlocked(req) {
		dec := snap.tokenDeniedDecision()
		return snap, dec, true, api.ErrorText(api.CodeDenied, api.Detail("err.detail.access.permission_withdrawn", "op", fmt.Sprint(req.Op)), fmt.Sprintf("%s: the permission was withdrawn: %s", req.Op, dec.Detail))
	}
	kitReq := snap.toKitRequest(req)
	allowed, nextInner, kitDec := snap.engine.StillValid(ctx, snap.inner, kitReq)
	changed := nextInner != snap.inner
	nextSnap := snap
	nextSnap.inner = nextInner
	dec := nextSnap.mapDecision(req, kitDec)
	if !allowed {
		return nextSnap, dec, true, api.ErrorText(api.CodeDenied, api.Detail("err.detail.access.permission_withdrawn", "op", fmt.Sprint(req.Op)), fmt.Sprintf("%s: the permission was withdrawn: %s", req.Op, dec.Detail))
	}
	return nextSnap, dec, changed, nil
}

// AuthorizeGrantInTx validates inside the caller's write transaction that
// caller holds every permission in rules for targetWindow without escalating
// past either active grants or API TokenScopes.
func (p *PDP) AuthorizeGrantInTx(ctx context.Context, r Repo, caller module.Caller, rules []dpol.Rule, targetWindow dpol.Window, metas map[string]api.OpMeta) error {
	if caller.User == did.Root && caller.TokenScopes == nil {
		return nil
	}
	if metas == nil {
		return fault.User(fault.Internal, "err.detail.access.authorization_metadata_unavailable", nil, "authorization metadata unavailable")
	}
	kitMetas, ok := toKitMetas(metas)
	if !ok {
		return fault.User(fault.Internal, "err.detail.access.authorization_metadata_unavailable", nil, "invalid authorization metadata")
	}
	var (
		eng *kitauthz.Engine
		err error
	)
	if p.Metas != nil {
		eng, _, err = p.ensureInit(ctx)
	} else {
		eng, err = p.buildEngine(kitMetas)
	}
	if err != nil {
		return fault.User(fault.Internal, "err.detail.access.authorization_metadata_unavailable", nil, "authorization metadata unavailable")
	}
	localNode := p.localNodeID()
	view := &repoReadView{r: r, metas: kitMetas, localNode: localNode}
	subj := toKitSubject(caller, localNode)
	delReq := kitauthz.DelegationRequest{
		Rules:  normalizeLocalNode(toKitRules(rules), localNode),
		Window: toKitWindow(targetWindow),
	}
	if err := eng.AuthorizeDelegationInTx(ctx, view, subj, delReq); err != nil {
		return fault.User(fault.Denied, "err.detail.access.cannot_delegate", map[string]string{"detail": err.Error()}, "%v", err)
	}
	return nil
}

// Summary returns the caller's currently active role names and admin status
// directly from the PDP snapshot.
func (p *PDP) Summary(ctx context.Context, caller module.Caller) (roles []string, admin bool, err error) {
	snap := p.Snapshot(ctx, caller)
	if snap.loadErr || snap.inner == nil {
		return nil, false, fault.User(fault.Denied, "err.detail.access.authz_unavailable", nil, "authorization data unreadable")
	}
	if refusal, refused := snap.inner.Refusal(); refused {
		switch refusal.Reason {
		case audit.ReasonAccountDisabled:
			return nil, false, fault.User(fault.Denied, "err.detail.identity.account_disabled", map[string]string{"name": caller.User}, "account %s is disabled", caller.User)
		case audit.ReasonAccountDeleted:
			return nil, false, fault.User(fault.Denied, "err.detail.identity.account_deleted", map[string]string{"name": caller.User}, "account %s no longer exists", caller.User)
		default:
			return nil, false, fault.User(fault.Denied, "err.detail.access.authz_unavailable", nil, "authorization data unreadable")
		}
	}
	return snap.Roles(), snap.IsAdmin(), nil
}

// uowTransactor adapts port.UnitOfWork[Repo] to air-kit's spi.Transactor.
type uowTransactor struct {
	store     port.UnitOfWork[Repo]
	metas     map[string]schema.ActionMeta
	localNode func() string
}

func (u *uowTransactor) Read(ctx context.Context, fn func(spi.ReadView) error) error {
	localID := "local"
	if u.localNode != nil {
		localID = u.localNode()
	}
	return u.store.Read(ctx, func(r Repo) error {
		return fn(&repoReadView{r: r, metas: u.metas, localNode: localID})
	})
}

// repoReadView adapts a single AirCLI-CTL Repo transaction to air-kit's spi.ReadView.
// Role versions fetched during GrantsOf are cached for the transaction lifetime
// so RoleVersions avoids a duplicate SQLite Current() query.
type repoReadView struct {
	r         Repo
	metas     map[string]schema.ActionMeta
	localNode string
	roles     map[string]port.RoleVersion
	queried   map[string]bool
}

func (v *repoReadView) Revision(_ context.Context, _ string) (int64, error) {
	return v.r.AuthzRevision()
}

func (v *repoReadView) GetPrincipal(_ context.Context, _, subjectID string) (spi.PrincipalRecord, error) {
	if subjectID == did.Root {
		return spi.PrincipalRecord{
			ID:         did.Root,
			Status:     spi.StatusActive,
			BreakGlass: true,
			Attrs:      map[string]string{"user": did.Root},
		}, nil
	}
	a, err := v.r.Account(subjectID)
	switch {
	case errors.Is(err, fault.NotFound):
		return spi.PrincipalRecord{ID: subjectID, Status: spi.StatusDeleted}, nil
	case err != nil:
		return spi.PrincipalRecord{}, err
	case a.Disabled:
		return spi.PrincipalRecord{ID: subjectID, Status: spi.StatusDisabled}, nil
	}
	groups, err := v.r.GroupsOf(subjectID)
	if err != nil {
		return spi.PrincipalRecord{}, err
	}
	rawAttrs, err := v.r.AttrsOf(subjectID)
	if err != nil {
		return spi.PrincipalRecord{}, err
	}
	attrs := make(map[string]string, len(rawAttrs)+1)
	maps.Copy(attrs, rawAttrs)
	attrs["user"] = subjectID
	return spi.PrincipalRecord{
		ID:     subjectID,
		Status: spi.StatusActive,
		Groups: groups,
		Attrs:  attrs,
	}, nil
}

func (v *repoReadView) loadRoles(roleNames []string) error {
	if len(roleNames) == 0 {
		return nil
	}
	if v.roles == nil {
		v.roles = make(map[string]port.RoleVersion, len(roleNames))
		v.queried = make(map[string]bool, len(roleNames))
	}
	var missing []string
	for _, name := range roleNames {
		if !v.queried[name] {
			missing = append(missing, name)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	vs, err := v.r.Current(missing)
	if err != nil {
		return err
	}
	for _, name := range missing {
		v.queried[name] = true
	}
	for _, rv := range vs {
		v.roles[rv.Role] = rv
	}
	return nil
}

func (v *repoReadView) GrantsOf(_ context.Context, _, subjectID string) ([]spi.Grant, error) {
	held, err := v.r.GrantsOf(subjectID)
	if err != nil {
		return nil, err
	}
	var roleNames []string
	for _, g := range held {
		if g.Source == port.GrantRole && g.Role != "" && g.Role != port.RoleAdmin && !slices.Contains(roleNames, g.Role) {
			roleNames = append(roleNames, g.Role)
		}
	}
	if err := v.loadRoles(roleNames); err != nil {
		return nil, err
	}
	out := make([]spi.Grant, 0, len(held))
	for _, g := range held {
		if g.Source == port.GrantRole {
			if g.Role == port.RoleAdmin {
				out = append(out, spi.Grant{
					ID:        "role/admin",
					Source:    spi.GrantRole,
					Role:      port.RoleAdmin,
					NotBefore: g.NotBefore,
					NotAfter:  g.NotAfter,
				})
				continue
			}
			rv, ok := v.roles[g.Role]
			if !ok {
				continue
			}
			out = append(out, spi.Grant{
				ID:        rv.Label(),
				Source:    spi.GrantRole,
				Role:      g.Role,
				NotBefore: g.NotBefore,
				NotAfter:  g.NotAfter,
			})
			continue
		}
		out = append(out, spi.Grant{
			ID:        g.Label(),
			Source:    spi.GrantDirect,
			Rules:     normalizeLocalNode(toKitRules(g.Rules), v.localNode),
			NotBefore: g.NotBefore,
			NotAfter:  g.NotAfter,
		})
	}
	return out, nil
}

func (v *repoReadView) RoleVersions(_ context.Context, _ string, roles []string) ([]spi.RoleVersion, error) {
	if len(roles) == 0 {
		return nil, nil
	}
	var out []spi.RoleVersion
	var query []string
	for _, role := range roles {
		if role == port.RoleAdmin {
			out = append(out, spi.RoleVersion{
				Role:    port.RoleAdmin,
				Version: 1,
				Rules:   adminTemplateKit(v.metas),
			})
			continue
		}
		query = append(query, role)
	}
	if err := v.loadRoles(query); err != nil {
		return nil, err
	}
	for _, role := range query {
		rv, ok := v.roles[role]
		if !ok {
			continue
		}
		out = append(out, spi.RoleVersion{
			Role:    rv.Role,
			Version: rv.Version,
			Rules:   normalizeLocalNode(toKitRules(rv.Rules), v.localNode),
		})
	}
	return out, nil
}
