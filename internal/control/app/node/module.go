package node

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// Repo is the module's persistence view.
type Repo = port.NodeRepo

// Module is the multi-node hub/spoke use-case module.
// NotifyForwardReceiver handles Hub-side Spoke alert ingestion and node revoke/leave hooks.
type NotifyForwardReceiver interface {
	HandleSpokeReport(ctx context.Context, p api.NodeNotifyReportParams) (api.NodeNotifyReportResult, error)
	OnNodeRevoked(ctx context.Context, nodeID string) error
	OnSpokeLeave(ctx context.Context) error
}

// NotifyForwardSource flushes buffered Spoke alerts to the Hub over a SessionPeer.
type NotifyForwardSource interface {
	FlushToHub(ctx context.Context, peer SessionPeer) error
}

type Module struct {
	Env        module.Env
	Store      port.UnitOfWork[Repo]
	Portable   Portable
	Plans      PlanApplier
	Archives   ArchiveStore
	EnrollDial EnrollDialer
	// OutboundDial opens a hub session for spoke-side confirm reports.
	OutboundDial DialFunc
	// Inventory builds the non-authoritative directory snapshot pushed each heartbeat.
	Inventory InventorySource
	// HostCapabilities builds the live host-capability snapshot pushed each heartbeat.
	HostCapabilities module.HostCapabilitySource
	// Log receives structured warnings for non-fatal background failures (e.g. capability push).
	Log *slog.Logger
	// Sealer seals node/platform private keys at rest under the control master key.
	Sealer port.Sealer
	// Tunnels tracks active multiplexed tunnels to Spokes (lazy-initialized if nil).
	Tunnels *TunnelRegistry
	// LocalOp executes OpRPC requests targeting this node in-process.
	LocalOp LocalOpFunc
	// DescribeFacts answers StreamDescribe: facts only, no Authorize.
	DescribeFacts func(ctx context.Context, p api.NodeDescribeParams) (api.NodeDescribed, error)
	// DropPlan answers StreamDropPlan: deletes a stored reconcile plan on this node.
	DropPlan func(id string)
	// SessionStream handles inbound interactive StreamSession (0x04) connections.
	SessionStream func(ctx context.Context, st net.Conn)
	// Telemetry receives real-time telemetry frames pushed on StreamTelemetry (0x02).
	Telemetry TelemetrySink
	// RunHostMetrics runs the host Sentinel agent loop, pushing typed Envelope JSON frames to emit.
	RunHostMetrics func(ctx context.Context, interval time.Duration, emit func(raw []byte) error) error
	// OnLocalTelemetryChange is notified when hub/spoke mode changes so the local
	// telemetry lane immediately reconciles (and rekeys when switching between
	// standalone and hub) its active node identity.
	OnLocalTelemetryChange func(ctx context.Context, fromNodeID, toNodeID string)
	// SSOKeys returns the Hub's public ticket-verification keys for Spoke sync.
	SSOKeys func(ctx context.Context) ([]port.SSOVerifyKey, error)
	// SyncSSOKeys stores Hub ticket-verification keys locally on a Spoke.
	SyncSSOKeys func(ctx context.Context, keys []port.SSOVerifyKey) error
	// Target loads the authorization metadata and facts of an operation on this node.
	Target func(ctx context.Context, caller module.Caller, op api.Op, raw json.RawMessage) (api.OpMeta, module.Resource, error)
	// NotifyForward handles Hub-side Spoke notification batches and revoke/leave lifecycle.
	NotifyForward NotifyForwardReceiver
	// NotifyForwardSource flushes coalesced Spoke notifications to the Hub (only when !localHub).
	NotifyForwardSource NotifyForwardSource
	// BackupBridge connects Hub node session/heartbeat to backup.Module.
	BackupBridge port.BackupNodeBridge
	// Spoke-side backup execution dependencies:
	BackupBlobs   port.BlobStoreFactory
	BackupCodec   port.BackupCodec
	HostBackup    port.HostBackupStreamer
	BackupTempDir string

	tunnelInit       sync.Once
	workLeaseOnce    sync.Once
	workLeases       *WorkLeaseManager
	relayMu          sync.Mutex
	relayFiles       map[string]relayFileEntry
	relayCleanupOnce sync.Once
	startOnce        sync.Once
	startedAt        int64
	spokeMu          sync.Mutex
	spokeStop        func()
}

func (m *Module) localStartAt(now int64) int64 {
	m.startOnce.Do(func() {
		m.startedAt = now
	})
	return m.startedAt
}

func (m *Module) setSpokeStop(fn func()) {
	m.spokeMu.Lock()
	m.spokeStop = fn
	m.spokeMu.Unlock()
}

func (m *Module) stopSpoke() {
	m.spokeMu.Lock()
	fn := m.spokeStop
	m.spokeMu.Unlock()
	if fn != nil {
		fn()
	}
}

func (m *Module) notifyLocalTelemetryChange(ctx context.Context, fromNodeID, toNodeID string) {
	if m.OnLocalTelemetryChange != nil {
		m.OnLocalTelemetryChange(ctx, fromNodeID, toNodeID)
	}
}

// Registry returns the module's TunnelRegistry (initializing lazily if needed).
func (m *Module) Registry() *TunnelRegistry {
	m.tunnelInit.Do(func() {
		if m.Tunnels == nil {
			m.Tunnels = NewTunnelRegistry()
		}
	})
	return m.Tunnels
}

// Router returns a NodeRouter configured for this Module.
func (m *Module) Router() *NodeRouter {
	return &NodeRouter{
		LocalNodeID: func() string {
			if m.Store == nil {
				return ""
			}
			var id string
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = m.Store.Read(ctx, func(r Repo) error {
				if h, err := r.HubGet(); err == nil {
					id = h.NodeID
				}
				return nil
			})
			return id
		},
		Tunnels: m.Registry(),
		Local: func(ctx context.Context, req api.Request, send func(api.Response) bool) api.Response {
			if m.LocalOp == nil {
				return api.Response{ID: req.ID, Error: api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), "local dispatcher unavailable")}
			}
			return m.LocalOp(ctx, req, send)
		},
		LocalDescribe: func(ctx context.Context, p api.NodeDescribeParams) (api.NodeDescribed, error) {
			if m.DescribeFacts == nil {
				return api.NodeDescribed{}, api.ErrorText(api.CodeInternal, api.Detail("err.detail.ctl.node_describe_is_not_wired"), "node describe is not wired")
			}
			return m.DescribeFacts(ctx, p)
		},
		LocalDropPlan: func(id string) error {
			if m.DropPlan == nil {
				return api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), "local plan drop unavailable")
			}
			m.DropPlan(id)
			return nil
		},
	}
}

// Name is the module name.
func (m *Module) Name() string { return "node" }

// Ops is the operation table.
func (m *Module) Ops() []module.OpDef {
	nodeID := module.Named(module.Node, func(p *api.NodeShowParams) string { return p.ID })
	renameID := module.Named(module.Node, func(p *api.NodeRenameParams) string { return p.ID })
	labelsID := module.Named(module.Node, func(p *api.NodeLabelsSetParams) string { return p.ID })
	revokeID := module.Named(module.Node, func(p *api.NodeRevokeParams) string { return p.ID })
	tokenID := module.Named(module.Node, func(p *api.NodeTokenRevokeParams) string { return p.ID })
	hbID := module.Named(module.Node, func(p *api.NodeHeartbeatParams) string { return p.NodeID })
	invID := module.Named(module.Node, func(p *api.NodeInventoryReportParams) string { return p.NodeID })
	desNode := module.Named(module.Node, func(p *api.NodeDesiredSubmitParams) string { return p.NodeID })
	desGet := module.Named(module.Node, func(p *api.NodeDesiredGetParams) string { return p.NodeID })
	desAck := module.Named(module.Node, func(p *api.NodeDesiredAckParams) string { return p.NodeID })
	syncID := module.Named(module.Node, func(p *api.NodeSyncShowParams) string { return p.ID })
	syncCancel := module.Named(module.Node, func(p *api.NodeSyncCancelParams) string { return p.ID })
	resID := module.Named(module.Node, func(p *api.NodeRestoreShowParams) string { return p.ID })
	resCancel := module.Named(module.Node, func(p *api.NodeRestoreCancelParams) string { return p.ID })
	kind := module.Kind(module.Node)
	auth := api.OpMeta{Mode: api.ModeAuthorized}
	internal := api.OpMeta{Mode: api.ModeInternal}
	return []module.OpDef{
		module.Typed(module.OpDef{Op: api.OpNodeHubStatus, Meta: auth, Effect: module.Read, Resource: kind}, m.hubStatus),
		module.Typed(module.OpDef{Op: api.OpNodeHubEnable, Meta: auth, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind}, m.hubEnable),
		module.Typed(module.OpDef{Op: api.OpNodeHubDisable, Meta: auth, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind}, m.hubDisable),
		module.Typed(module.OpDef{Op: api.OpNodeTokenCreate, Meta: auth, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind}, m.tokenCreate),
		module.Typed(module.OpDef{Op: api.OpNodeTokenList, Meta: auth, Effect: module.Read, Resource: kind}, m.tokenList),
		module.Typed(module.OpDef{Op: api.OpNodeTokenRevoke, Meta: auth, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: tokenID}, m.tokenRevoke),
		module.Typed(module.OpDef{Op: api.OpNodeJoin, Meta: internal, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind}, m.join),
		module.Typed(module.OpDef{Op: api.OpNodeLeave, Meta: auth, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind}, m.leave),
		module.Typed(module.OpDef{Op: api.OpNodeList, Meta: auth, Effect: module.Read, Resource: kind, ListFilter: nodeItems()}, m.list),
		module.Typed(module.OpDef{Op: api.OpNodeShow, Meta: auth, Effect: module.Read, Resource: nodeID}, m.show),
		module.Typed(module.OpDef{Op: api.OpNodeRename, Meta: auth, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: renameID}, m.rename),
		module.Typed(module.OpDef{Op: api.OpNodeLabelsSet, Meta: auth, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: labelsID}, m.labelsSet),
		module.Typed(module.OpDef{Op: api.OpNodeRevoke, Meta: auth, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: revokeID}, m.revoke),
		module.Typed(module.OpDef{Op: api.OpNodeHeartbeat, Meta: internal, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: hbID}, m.heartbeat),
		module.Typed(module.OpDef{Op: api.OpNodeInventoryReport, Meta: internal, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: invID}, m.inventoryReport),
		module.Typed(module.OpDef{Op: api.OpNodeHostCapabilitiesReport, Meta: internal, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: invID}, m.hostCapabilitiesReport),
		module.Typed(module.OpDef{Op: api.OpNodeDesiredSubmit, Meta: auth, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: desNode}, m.desiredSubmit),
		module.Typed(module.OpDef{Op: api.OpNodeDesiredGet, Meta: internal, Effect: module.Read, Resource: desGet}, m.desiredGet),
		module.Typed(module.OpDef{Op: api.OpNodeDesiredAck, Meta: internal, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: desAck}, m.desiredAck),
		module.Typed(module.OpDef{Op: api.OpNodeSyncCreate, Meta: auth, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind}, m.syncCreate),
		module.Typed(module.OpDef{Op: api.OpNodeSyncShow, Meta: auth, Effect: module.Read, Resource: syncID}, m.syncShow),
		module.Typed(module.OpDef{Op: api.OpNodeSyncList, Meta: auth, Effect: module.Read, Resource: kind}, m.syncList),
		module.Typed(module.OpDef{Op: api.OpNodeSyncCancel, Meta: auth, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: syncCancel}, m.syncCancel),
		module.Typed(module.OpDef{Op: api.OpNodeRestoreCreate, Meta: auth, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind}, m.restoreCreate),
		module.Typed(module.OpDef{Op: api.OpNodeRestoreShow, Meta: auth, Effect: module.Read, Resource: resID}, m.restoreShow),
		module.Typed(module.OpDef{Op: api.OpNodeRestoreList, Meta: auth, Effect: module.Read, Resource: kind}, m.restoreList),
		module.Typed(module.OpDef{Op: api.OpNodeRestoreCancel, Meta: auth, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: resCancel}, m.restoreCancel),
		module.Typed(module.OpDef{Op: api.OpNodeWorkReport, Meta: internal, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: kind}, m.workReport),
		module.Typed(module.OpDef{Op: api.OpNodeNotifyReport, Meta: internal, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: kind}, m.notifyReport),
		module.Typed(module.OpDef{Op: api.OpNodeBackupGrant, Meta: internal, Effect: module.Read, Resource: kind}, m.backupGrant),
		module.Typed(module.OpDef{Op: api.OpNodeBackupReport, Meta: internal, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: kind}, m.backupReport),
		module.Typed(module.OpDef{Op: api.OpNodeEnroll, Meta: auth, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind}, m.enroll),
		module.Typed(module.OpDef{Op: api.OpNodeDescribe, Meta: internal, Effect: module.Read, Resource: module.NoResource}, m.describe),
	}
}

// IsSpokeMode reports whether this host is enrolled as a Spoke (mode == HubSpoke).
func (m *Module) IsSpokeMode(ctx context.Context) bool {
	if m.Store == nil {
		return false
	}
	var spoke bool
	_ = m.Store.Read(ctx, func(r Repo) error {
		h, err := m.hubGet(r)
		if err == nil {
			spoke = h.Mode != dn.HubOn && h.HubEndpoint != "" && h.NodeID != ""
		}
		return nil
	})
	return spoke
}

func (m *Module) describe(c module.TypedCall[api.NodeDescribeParams]) (any, error) {
	p := c.Params
	if m.DescribeFacts == nil {
		return nil, api.ErrorText(api.CodeInternal, api.Detail("err.detail.ctl.node_describe_is_not_wired"), "node describe is not wired")
	}
	return m.DescribeFacts(c.Ctx, *p)
}

type idReader struct {
	ids interface{ Secret(int) []byte }
}

func (r idReader) Read(p []byte) (int, error) {
	b := r.ids.Secret(len(p))
	copy(p, b)
	return len(p), nil
}

func (m *Module) rand() idReader { return idReader{ids: m.Env.IDs} }

func (m *Module) now() int64 { return m.Env.Clock.Now().Unix() }

func nodeItems() *module.ListFilter {
	return module.FieldItems(
		api.OpNodeShow,
		module.Node,
		func(r api.NodeListResult) []api.NodeInfo { return r.Nodes },
		func(r api.NodeListResult, kept []api.NodeInfo) api.NodeListResult { r.Nodes = kept; return r },
		func(n api.NodeInfo) string { return n.ID },
	)
}
