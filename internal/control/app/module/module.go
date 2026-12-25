// Package module is the base of the control plane's use-case modules
// (L4.0): the operation table entry (OpDef: authorization mode, effect,
// confirmation tier, resource loader, handler), one authorized invocation
// (Call) and the environment every module gets (Env).
package module

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

// Effect says whether an operation changes state.
type Effect int

const (
	Read Effect = iota + 1
	// Write changes the managed system or its records: it needs a
	// confirmation tier on the web and the read-only mode refuses it.
	Write
	// SelfService changes only the caller's own interface settings or reading
	// state: no confirmation, not refused by the read-only mode, authorized
	// and audited like every operation.
	SelfService
)

// Caller is who a request runs for, as the entry resolved it.
type Caller struct {
	// UID is the host uid of the account (0 when unbound or root).
	UID  uint32
	User string // account name
	Host string // bound host user
	// Delegate is the entry that presented the account ("ctl-service"
	// for the web console, "remote-cli"; empty on ctl.sock).
	Delegate string
	// Via is the channel: "cli" (ctl.sock), "web", "remote-cli",
	// "internal" (InternalCaller).
	Via string
	// Session is the id of the login session the request came with
	// (empty for ctl.sock, an API token or an internal principal).
	Session string
	// TokenScopes optionally restricts a Scoped API Token (actl_...) to
	// subsets of operations, nodes, and services, intersected with grants.
	TokenScopes *TokenScopes
	// TokenID is the scoped API token id when the request authenticated
	// with one (empty otherwise). JIT binds HTTP token callers to it.
	TokenID string
	// internal is the internal principal (InternalCaller); no entry can
	// set it: the field is unexported and archtest allows InternalCaller
	// only in the background code that needs it.
	internal string
}

// TokenScopes bounds a Scoped API Token. Empty slices mean unrestricted on that axis.
type TokenScopes struct {
	Ops      []string
	Nodes    []string
	Services []string
}

// Allows reports whether the token scopes permit op on nodeID and serviceName.
// ops uses the same prefix wildcard as a role rule. nodes matches only the
// request execution node. A written nodes or services axis fails closed when
// that target is missing. collection leaves the services axis to the per-item judgment.
func (s *TokenScopes) Allows(op, nodeID, serviceName string, collection bool) bool {
	if s == nil {
		return true
	}
	if len(s.Ops) > 0 && !matchesAnyPattern(s.Ops, op) {
		return false
	}
	if len(s.Nodes) > 0 && (nodeID == "" || !slices.Contains(s.Nodes, nodeID)) {
		return false
	}
	if len(s.Services) > 0 && !collection && (serviceName == "" || !slices.Contains(s.Services, serviceName)) {
		return false
	}
	return true
}

// The internal principals: the control service's own background requests,
// one per purpose. None is an account (an account name cannot hold ":");
// authorization allows each its one operation (control/app/authz), and
// archtest lets only its own package make it (rule internal-caller).
const (
	// RenewPrincipal renews ACME certificates (control/app/cert).
	RenewPrincipal = "system:cert-renew"
	// ReconcilePrincipal applies the automatic corrections the auto
	// policy permits (control/app/reconcile).
	ReconcilePrincipal = "system:reconcile"
	// RotationPrincipal re-delivers a rotated secret to the services
	// using it (control/app/service).
	RotationPrincipal = "system:secret-rotation"
	// DiscoveryPrincipal registers, refreshes and collects the services
	// of the Docker objects discovery finds (control/app/discovery).
	DiscoveryPrincipal = "system:discovery"
)

// InternalCaller is the caller of the control service's own background
// request as principal: its User is the principal, so the audit names it
// as the actor.
func InternalCaller(principal string) Caller {
	return Caller{User: principal, Via: "system", internal: principal}
}

// Internal is the caller's internal principal ("" for every account and
// every entry).
func (c Caller) Internal() string { return c.internal }

// Grant is the authorization a call runs under.
type Grant struct {
	Decision Decision
	Resource Resource
	// Hub holds Hub's precomputed follow-up decisions (service.adopt,
	// reconcile.apply, per-service service.show) carried explicitly to
	// handlers on both Hub local and Spoke execution.
	Hub HubDecision
}

// Field reports whether the grant's explicit FieldSet includes name.
func (g Grant) Field(name string) bool {
	return g.Decision.Fields.Allows(name)
}

// Call is one authorized invocation.
type Call struct {
	Ctx       context.Context
	Caller    Caller
	Grant     Grant
	RequestID string
	Params    any
	// NodeID is the node this request executes on (empty = this node).
	NodeID string
	// ExecSeq is the host agent's exec_log sequence of a forwarded change.
	ExecSeq int64
	// Emit sends one streamed result before the final one (streamed
	// operations only).
	Emit func(res any) error
	// Recv reads the next session.input frame (session operations on a
	// connection that carries sessions, api.Spec.Session).
	Recv func() (api.SessionInput, error)
}

// Audited is a handler's result whose audit result record carries
// Detail (a session's summary); the caller gets Result.
type Audited struct {
	Result any
	Detail string
}

type inboundKey struct{}

// WithInbound gives a request's context the reader of the next frame on
// its connection: a session operation reads its session.input frames
// with it (the CLI servers and the web session channel; other web
// requests and internal ones have none).
func WithInbound(ctx context.Context, next func() ([]byte, error)) context.Context {
	return context.WithValue(ctx, inboundKey{}, next)
}

// InboundOf is the frame reader WithInbound gave ctx, or nil.
func InboundOf(ctx context.Context) func() ([]byte, error) {
	next, _ := ctx.Value(inboundKey{}).(func() ([]byte, error))
	return next
}

type nodeKey struct{}

// WithNode records the execution node of this request.
func WithNode(ctx context.Context, nodeID string) context.Context {
	return context.WithValue(ctx, nodeKey{}, nodeID)
}

// NodeOf is the execution node WithNode gave ctx, or "".
func NodeOf(ctx context.Context) string {
	id, _ := ctx.Value(nodeKey{}).(string)
	return id
}

type transportSessionKey struct{}

// WithTransportSession binds ctx to a connection-scoped session id (CLI
// local/remote sockets, and any other long-lived transport). JIT grants
// issued on that connection record this id and are revoked when it ends.
func WithTransportSession(ctx context.Context, sessionID string) context.Context {
	return context.WithValue(ctx, transportSessionKey{}, sessionID)
}

// TransportSessionOf is the connection session WithTransportSession gave
// ctx, or "".
func TransportSessionOf(ctx context.Context) string {
	id, _ := ctx.Value(transportSessionKey{}).(string)
	return id
}

// HubDecision is Hub's precomputed follow-up authorization carried on
// Grant into both local execution and Spoke Execute. Handlers consume it;
// they do not ask the PDP again.
// Adopt is Hub's service.adopt decision for service.create.
// Apply is Hub's reconcile.apply decision for issuing a plan id.
// Show is Hub's service.show verdict per service name; missing entries
// are denied (fail-closed).
type HubDecision struct {
	Adopt bool
	Apply bool
	Show  map[string]bool
}

// AllowsShow reports Hub's service.show verdict for name.
func (d HubDecision) AllowsShow(name string) bool {
	return d.Show[name]
}

// Handler runs an operation.
type Handler func(c *Call) (any, error)

// ResourceLoader loads the facts policy needs about the target.
type ResourceLoader func(ctx context.Context, c Caller, params any) (Resource, error)

// NoResource is the loader of operations about nothing in particular.
func NoResource(context.Context, Caller, any) (Resource, error) {
	return EmptyResource(), nil
}

// SystemResource is the loader of host-wide operations.
func SystemResource(context.Context, Caller, any) (Resource, error) {
	return SystemResourceValue(), nil
}

// Named is the loader of operations on a resource of kind named by the
// params (name returns the name; "" = the kind as a whole).
func Named[P any](kind string, name func(*P) string) ResourceLoader {
	return func(_ context.Context, _ Caller, params any) (Resource, error) {
		if p, ok := params.(*P); ok {
			return NamedResource(kind, name(p)), nil
		}
		return KindResource(kind), nil
	}
}

// Kind is the loader of operations on a kind of resource as a whole.
func Kind(kind string) ResourceLoader {
	return func(context.Context, Caller, any) (Resource, error) {
		return KindResource(kind), nil
	}
}

// MatchOpPattern reports whether pattern (exact op or prefix ending in ".*")
// matches op.
func MatchOpPattern(pattern, op string) bool {
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasSuffix(prefix, ".") && strings.HasPrefix(op, prefix)
	}
	return pattern == op
}

func matchesAnyPattern(patterns []string, op string) bool {
	for _, pat := range patterns {
		if MatchOpPattern(pat, op) {
			return true
		}
	}
	return false
}

// OpDef is one entry of the operation table.
type OpDef struct {
	Op       api.Op
	Meta     api.OpMeta
	Effect   Effect
	Confirm  api.Confirm
	Resource ResourceLoader
	Handler  Handler
	// ParamsType, when set by Typed, records the expected *P params type for contract tests.
	ParamsType reflect.Type
	// Fields are the result fields this operation can crop. Empty means
	// the handler does not crop by field.
	Fields []string
	// ListFilter, when set on a non-streaming op, post-filters a list result:
	// each item is re-authorized with the matching read operation's facts.
	ListFilter *ListFilter
	// StreamFilter, when set on a streaming op, authorizes each emitted frame
	// before it is sent to the caller.
	StreamFilter *StreamFilter
	// HostCap, when non-nil, declares the host capability that must be ready
	// on the target execution node before Handler runs. Enforced uniformly by
	// the dispatcher for both local (Hub/standalone) and Spoke execution.
	HostCap HostCapRequirement
}

// ItemScopeOf returns the operation's item-level authorization scope and
// whether either ListFilter or StreamFilter is declared.
func (d OpDef) ItemScopeOf() (ItemScope, bool) {
	if d.ListFilter != nil {
		return d.ListFilter.ItemScope, true
	}
	if d.StreamFilter != nil {
		return d.StreamFilter.ItemScope, true
	}
	return ItemScope{}, false
}

// ItemScope is the authorization target shared by ListFilter and StreamFilter.
type ItemScope struct {
	Op    api.Op
	Kind  string
	Owner bool
	// NoOpen disables collection opening and Op rewriting by ItemOp: callers
	// must hold the parent operation itself, and the filter only filters items.
	NoOpen bool
}

// OpensCollection reports whether requests for an operation with this scope
// may open a collection or rewrite a named item check to Op.
func (s ItemScope) OpensCollection() bool { return !s.NoOpen }

// ListFilter declares how a non-streaming list result is post-filtered after
// the handler returns.
type ListFilter struct {
	ItemScope
	Names func(any) []string
	Keep  func(any, func(string) bool) any
	// LoadFacts optionally batch-loads authoritative policy.Resource facts for
	// the handler result items using ctx (single read transaction, O(1) DB txns).
	LoadFacts func(ctx context.Context, res any) ([]ItemFact, error)
}

// StreamFilter declares how each emitted frame of a streaming operation is
// authorized before it is sent to the caller.
type StreamFilter struct {
	ItemScope
	ItemName func(any) string
}

// Module is a use-case module.
type Module interface {
	Name() string
	Ops() []OpDef
}

// Contract declares a composition component's owned data, capabilities and
// required capabilities. A contract may describe a read-side component
// separately from the module that writes the same bounded context.
type Contract struct {
	Name     string
	Owns     []string
	Provides []string
	Requires []string
}

// ValidateContracts verifies module declarations and their capability graph.
// Every operation module must have a contract. Adapter and read-side contracts
// may be additional graph nodes without an operation table.
func ValidateContracts(mods []Module, contracts []Contract) error {
	var problems []string
	byName := make(map[string]Contract, len(contracts))
	providers := map[string]string{}
	owners := map[string]string{}
	for _, c := range contracts {
		if c.Name == "" {
			problems = append(problems, "contract has no name")
			continue
		}
		if _, exists := byName[c.Name]; exists {
			problems = append(problems, "duplicate contract: "+c.Name)
			continue
		}
		byName[c.Name] = c
		for _, data := range c.Owns {
			if previous, exists := owners[data]; exists {
				problems = append(problems, fmt.Sprintf("data %s owned by both %s and %s", data, previous, c.Name))
			} else {
				owners[data] = c.Name
			}
		}
		for _, capability := range c.Provides {
			if previous, exists := providers[capability]; exists {
				problems = append(problems, fmt.Sprintf("capability %s provided by both %s and %s", capability, previous, c.Name))
			} else {
				providers[capability] = c.Name
			}
		}
	}
	moduleNames := map[string]bool{}
	for _, m := range mods {
		name := m.Name()
		if moduleNames[name] {
			problems = append(problems, "duplicate module: "+name)
		}
		moduleNames[name] = true
		if _, ok := byName[name]; !ok {
			problems = append(problems, "module has no contract: "+name)
		}
	}
	graph := map[string][]string{}
	for _, c := range contracts {
		for _, required := range c.Requires {
			provider, ok := providers[required]
			if !ok {
				problems = append(problems, fmt.Sprintf("%s requires missing capability %s", c.Name, required))
				continue
			}
			graph[c.Name] = append(graph[c.Name], provider)
		}
	}
	state := map[string]uint8{}
	var visit func(string, []string)
	visit = func(name string, path []string) {
		switch state[name] {
		case 1:
			cycle := append(path, name)
			problems = append(problems, "dependency cycle: "+strings.Join(cycle, " -> "))
			return
		case 2:
			return
		}
		state[name] = 1
		for _, dependency := range graph[name] {
			visit(dependency, append(path, name))
		}
		state[name] = 2
	}
	var names []string
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		visit(name, nil)
	}
	if len(problems) == 0 {
		return nil
	}
	sort.Strings(problems)
	return fmt.Errorf("control-plane module contracts: %s", strings.Join(problems, "; "))
}

// Notifier is the single unified producer contract for notifications and
// alert signals. The durable inbox and outbox own deduplication, grouping,
// and channel delivery state.
type Notifier interface {
	Emit(ctx context.Context, sig notify.AlertSignal) error
}

// EventPublisher publishes a committed business fact.
type EventPublisher interface {
	Publish(ctx context.Context, kind, subject, data string)
}

// EventAppender records a fact inside the caller's transaction and announces
// it only after that transaction commits.
type EventAppender interface {
	Append(r port.EventRepo, kind, subject, data string) error
	Published(kind string)
}

// TransactionalEvents supports both independent publication and publication
// coupled to a business transaction.
type TransactionalEvents interface {
	EventPublisher
	EventAppender
}

// Configurer is a module that declares configuration items (the setting
// registry joins every module's declaration at start).
type Configurer interface {
	Settings() setting.Set
}

// Env is what every module gets.
type Env struct {
	Clock clock.Clock
	IDs   ids.IDs
}

// Now is the current time.
func (e Env) Now() time.Time { return e.Clock.Now() }

// Finisher commits a module's pending business change once the plan of
// its request committed (plan_pending, control/app/machine), deleting the
// pending record in the same transaction; a change already finished is
// not applied again.
type Finisher interface {
	Finish(ctx context.Context, requestID string, data []byte) error
}

// Requests runs a request (control/app/dispatch.Dispatcher).
type Requests interface {
	Dispatch(ctx context.Context, caller Caller, requestID string, req api.Request, send func(api.Response) bool)
}

// Internal runs op with params as caller (an InternalCaller) under
// requestID through d: the same authorization, audit and plan path as
// any request. It returns the request's error.
func Internal(ctx context.Context, d Requests, caller Caller, requestID string, op api.Op, params any) error {
	raw, err := json.Marshal(params)
	if err != nil {
		return err
	}
	var failed error
	d.Dispatch(ctx, caller, requestID, api.Request{ID: string(op), Op: op, Params: raw}, func(r api.Response) bool {
		if r.Error != nil {
			failed = r.Error
		}
		return true
	})
	return failed
}
