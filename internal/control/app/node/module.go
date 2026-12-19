package node

import (
	"context"
	"net"
	"sync"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// Repo is the module's persistence view.
type Repo = port.NodeRepo

// Module is the multi-node hub/spoke use-case module.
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
	// Sealer seals node/platform private keys at rest under the control master key.
	Sealer port.Sealer
	// Tunnels tracks active multiplexed tunnels to Spokes (lazy-initialized if nil).
	Tunnels *TunnelRegistry
	// LocalOp executes OpRPC requests targeting this node in-process.
	LocalOp LocalOpFunc
	// SessionStream handles inbound interactive StreamSession (0x04) connections.
	SessionStream func(ctx context.Context, st net.Conn)
	// Telemetry receives real-time telemetry frames pushed on StreamTelemetry (0x02).
	Telemetry TelemetrySink
	// SampleTelemetry collects one local host telemetry JSON payload for remote Spoke->Hub push.
	SampleTelemetry func(ctx context.Context) ([]byte, error)
	// OnLocalTelemetryChange is notified when hub/spoke mode changes so the local
	// telemetry lane immediately reconciles (and rekeys when switching between
	// standalone and hub) its active node identity.
	OnLocalTelemetryChange func(ctx context.Context, fromNodeID, toNodeID string)
	// SSOKeys returns the Hub's public ticket-verification keys for Spoke sync.
	SSOKeys func(ctx context.Context) ([]port.SSOVerifyKey, error)
	// SyncSSOKeys stores Hub ticket-verification keys locally on a Spoke.
	SyncSSOKeys func(ctx context.Context, keys []port.SSOVerifyKey) error

	tunnelInit sync.Once
	startOnce  sync.Once
	startedAt  int64
	spokeMu    sync.Mutex
	spokeStop  func()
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
			var id string
			_ = m.Store.Read(context.Background(), func(r Repo) error {
				if h, err := r.HubGet(); err == nil {
					id = h.NodeID
				}
				return nil
			})
			return id
		},
		Tunnels: m.Registry(),
		Local:   m.LocalOp,
	}
}

// Name is the module name.
func (m *Module) Name() string { return "node" }

// Ops is the operation table.
func (m *Module) Ops() []module.OpDef {
	nodeID := module.Named(policy.Node, func(p *api.NodeShowParams) string { return p.ID })
	renameID := module.Named(policy.Node, func(p *api.NodeRenameParams) string { return p.ID })
	labelsID := module.Named(policy.Node, func(p *api.NodeLabelsSetParams) string { return p.ID })
	revokeID := module.Named(policy.Node, func(p *api.NodeRevokeParams) string { return p.ID })
	tokenID := module.Named(policy.Node, func(p *api.NodeTokenRevokeParams) string { return p.ID })
	hbID := module.Named(policy.Node, func(p *api.NodeHeartbeatParams) string { return p.NodeID })
	invID := module.Named(policy.Node, func(p *api.NodeInventoryReportParams) string { return p.NodeID })
	desNode := module.Named(policy.Node, func(p *api.NodeDesiredSubmitParams) string { return p.NodeID })
	desGet := module.Named(policy.Node, func(p *api.NodeDesiredGetParams) string { return p.NodeID })
	desAck := module.Named(policy.Node, func(p *api.NodeDesiredAckParams) string { return p.NodeID })
	syncID := module.Named(policy.Node, func(p *api.NodeSyncShowParams) string { return p.ID })
	syncCancel := module.Named(policy.Node, func(p *api.NodeSyncCancelParams) string { return p.ID })
	resID := module.Named(policy.Node, func(p *api.NodeRestoreShowParams) string { return p.ID })
	resCancel := module.Named(policy.Node, func(p *api.NodeRestoreCancelParams) string { return p.ID })
	kind := module.Kind(policy.Node)
	return []module.OpDef{
		{Op: api.OpNodeHubStatus, Class: policy.AdminOnly, Effect: module.Read, Resource: kind, Handler: m.hubStatus},
		{Op: api.OpNodeHubEnable, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind, Handler: m.hubEnable},
		{Op: api.OpNodeHubDisable, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind, Handler: m.hubDisable},
		{Op: api.OpNodeTokenCreate, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind, Handler: m.tokenCreate},
		{Op: api.OpNodeTokenList, Class: policy.AdminOnly, Effect: module.Read, Resource: kind, Handler: m.tokenList},
		{Op: api.OpNodeTokenRevoke, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: tokenID, Handler: m.tokenRevoke},
		{Op: api.OpNodeJoin, Class: policy.Internal, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind, Handler: m.join},
		{Op: api.OpNodeLeave, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind, Handler: m.leave},
		{Op: api.OpNodeList, Class: policy.AdminOnly, Effect: module.Read, Resource: kind, Handler: m.list},
		{Op: api.OpNodeShow, Class: policy.AdminOnly, Effect: module.Read, Resource: nodeID, Handler: m.show},
		{Op: api.OpNodeRename, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: renameID, Handler: m.rename},
		{Op: api.OpNodeLabelsSet, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: labelsID, Handler: m.labelsSet},
		{Op: api.OpNodeRevoke, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: revokeID, Handler: m.revoke},
		{Op: api.OpNodeHeartbeat, Class: policy.Internal, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: hbID, Handler: m.heartbeat},
		{Op: api.OpNodeInventoryReport, Class: policy.Internal, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: invID, Handler: m.inventoryReport},
		{Op: api.OpNodeDesiredSubmit, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: desNode, Handler: m.desiredSubmit},
		{Op: api.OpNodeDesiredGet, Class: policy.Internal, Effect: module.Read, Resource: desGet, Handler: m.desiredGet},
		{Op: api.OpNodeDesiredAck, Class: policy.Internal, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: desAck, Handler: m.desiredAck},
		{Op: api.OpNodeSyncCreate, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind, Handler: m.syncCreate},
		{Op: api.OpNodeSyncShow, Class: policy.AdminOnly, Effect: module.Read, Resource: syncID, Handler: m.syncShow},
		{Op: api.OpNodeSyncList, Class: policy.AdminOnly, Effect: module.Read, Resource: kind, Handler: m.syncList},
		{Op: api.OpNodeSyncCancel, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: syncCancel, Handler: m.syncCancel},
		{Op: api.OpNodeRestoreCreate, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind, Handler: m.restoreCreate},
		{Op: api.OpNodeRestoreShow, Class: policy.AdminOnly, Effect: module.Read, Resource: resID, Handler: m.restoreShow},
		{Op: api.OpNodeRestoreList, Class: policy.AdminOnly, Effect: module.Read, Resource: kind, Handler: m.restoreList},
		{Op: api.OpNodeRestoreCancel, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: resCancel, Handler: m.restoreCancel},
		{Op: api.OpNodeWorkReport, Class: policy.Internal, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: kind, Handler: m.workReport},
		{Op: api.OpNodeEnroll, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind, Handler: m.enroll},
	}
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
