// Package notify owns the durable notification inbox, alert signal state,
// grouping, and outbound channel delivery outbox. Producers emit signals
// through module.Notifier.Emit; it imports no producer module.
package notify

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/i18n"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/outbox"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/periodic"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/resilience"
)

// Retention is how long notifications are kept after their last update.
const Retention = 90 * 24 * time.Hour

const (
	// Hub active firing signal cardinality caps.
	MaxActiveSignalsPerNode = 2048
	MaxActiveSignalsGlobal  = 10000

	deliveryPollInterval = 5 * time.Second
	deliveryLease        = 2 * time.Minute
	deliveryBatch        = 100
	maxDeliveryAttempts  = 6
)

// Repo is what the module persists: notifications, channels, signals, groups, deliveries.
type Repo = port.NotificationRepo

// Members lists the accounts holding a role (audiences "admins" and "role:<name>").
type Members interface {
	Members(ctx context.Context, role string) ([]string, error)
}

// MetricsSnapshot is the bounded-cardinality OpenMetrics projection exported by /metrics.
type MetricsSnapshot struct {
	QueueByState       map[string]int64
	DeadCount          int64
	Deliveries         map[[2]string]int64 // [kind, outcome] -> count
	CircuitState       map[string]int      // kind -> max breaker state (0=closed, 1=half_open, 2=open)
	SignalsByOrigin    map[string]int64
	SpokeLagMax        int64
	SpokeOverflowNodes int64 // origin -> count
}

// Module is the notify use-case module.
type Module struct {
	Env     module.Env
	Store   port.UnitOfWork[Repo]
	Outbox  *outbox.Relay
	Sealer  port.Sealer
	Members Members
	Summary func(ctx context.Context, caller module.Caller) (roles []string, admin bool, err error)
	Senders map[dn.ChannelKind]port.ChannelSender
	Log     *slog.Logger

	// IsSpokeMode reports whether this control service is running as a Spoke (!isLocal).
	// When true, Emit buffers local signals into the 3-table Spoke forward outbox.
	IsSpokeMode func(ctx context.Context) bool

	// Optional overrides for deterministic tests.
	GroupWait time.Duration

	initOnce           sync.Once
	breaker            *resilience.KeyedBreaker[string]
	sendLimiter        *resilience.KeyedLimiter[string]
	testLimiter        *resilience.KeyedLimiter[string]
	spokeLimiter       *resilience.KeyedLimiter[string]
	spokeGlobalLimiter *resilience.KeyedLimiter[string]
	wakeCh             chan struct{}
	inflight           sync.Map
	quotaMu            sync.Mutex
	topicQuota         map[string][]int64
	abuseMu            sync.Mutex
	spokeAbuse         map[string]int

	metricsMu      sync.Mutex
	deliveryCounts map[[2]string]int64
	signalCounts   map[string]int64
	jitterSeq      atomic.Uint64
}

// Inbox is the read side of the module.
type Inbox struct{ Store port.UnitOfWork[Repo] }

// Name is the module name.
func (m *Module) Name() string { return "notify" }

func (m *Module) ensureInit() {
	m.initOnce.Do(func() {
		m.breaker = resilience.NewKeyedBreaker[string](resilience.BreakerConfig{
			FailureThreshold: 5,
			OpenDuration:     30 * time.Second,
			HalfOpenProbes:   1,
			MaxKeys:          512,
		})
		m.sendLimiter = resilience.NewKeyedLimiter[string](resilience.LimiterConfig{
			Rate:    5,
			Burst:   20,
			MaxKeys: 512,
			IdleTTL: 30 * time.Minute,
		})
		m.testLimiter = resilience.NewKeyedLimiter[string](resilience.LimiterConfig{
			Rate:    0.2, // 1 test every 5s sustained
			Burst:   3,
			MaxKeys: 512,
			IdleTTL: 30 * time.Minute,
		})
		m.spokeLimiter = resilience.NewKeyedLimiter[string](resilience.LimiterConfig{
			Rate:    5,
			Burst:   100,
			MaxKeys: 2048,
			IdleTTL: 30 * time.Minute,
		})
		m.spokeGlobalLimiter = resilience.NewKeyedLimiter[string](resilience.LimiterConfig{
			Rate:    500,
			Burst:   1000,
			MaxKeys: 8,
		})
		m.wakeCh = make(chan struct{}, 1)
		m.deliveryCounts = map[[2]string]int64{}
		m.signalCounts = map[string]int64{}
	})
}

// wakeWorker nudges the background delivery loop without blocking hot paths.
func (m *Module) wakeWorker() {
	m.ensureInit()
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
}

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	self := func(_ context.Context, s module.Caller, _ any) (module.Resource, error) {
		return module.OwnedResource(module.Notification, s.User, s.User), nil
	}
	sysRes := module.Kind(module.Notification)
	selfMeta := api.OpMeta{Mode: api.ModeSelf}
	ownMeta := api.OpMeta{Mode: api.ModeAuthorized, OwnerRelation: true}
	authMeta := api.OpMeta{Mode: api.ModeAuthorized}
	return []module.OpDef{
		module.Typed(module.OpDef{Op: api.OpNotifyList, Meta: selfMeta, Effect: module.Read, Resource: self}, m.list),
		module.Typed(module.OpDef{Op: api.OpNotifyCount, Meta: selfMeta, Effect: module.Read, Resource: self}, m.count),
		module.Typed(module.OpDef{Op: api.OpNotifyRead, Meta: ownMeta, Effect: module.SelfService, Resource: self}, m.mark(true)),
		module.Typed(module.OpDef{Op: api.OpNotifyUnread, Meta: ownMeta, Effect: module.SelfService, Resource: self}, m.mark(false)),
		module.Typed(module.OpDef{Op: api.OpNotifyReadAll, Meta: ownMeta, Effect: module.SelfService, Resource: self}, m.markAll),
		module.Typed(module.OpDef{Op: api.OpNotifyChannelCreate, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sysRes}, m.channelCreate),
		module.Typed(module.OpDef{Op: api.OpNotifyChannelList, Meta: authMeta, Effect: module.Read, Resource: sysRes}, m.channelList),
		module.Typed(module.OpDef{Op: api.OpNotifyChannelGet, Meta: authMeta, Effect: module.Read, Resource: sysRes}, m.channelGet),
		module.Typed(module.OpDef{Op: api.OpNotifyChannelUpdate, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sysRes}, m.channelUpdate),
		module.Typed(module.OpDef{Op: api.OpNotifyChannelDelete, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: sysRes}, m.channelDelete),
		module.Typed(module.OpDef{Op: api.OpNotifyChannelTest, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sysRes}, m.channelTest),
		module.Typed(module.OpDef{Op: api.OpNotifyPipelineStatus, Meta: authMeta, Effect: module.Read, Resource: sysRes}, m.pipelineStatus),
		module.Typed(module.OpDef{Op: api.OpNotifyRouteCreate, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sysRes}, m.routeCreate),
		module.Typed(module.OpDef{Op: api.OpNotifyRouteList, Meta: authMeta, Effect: module.Read, Resource: sysRes}, m.routeList),
		module.Typed(module.OpDef{Op: api.OpNotifyRouteGet, Meta: authMeta, Effect: module.Read, Resource: sysRes}, m.routeGet),
		module.Typed(module.OpDef{Op: api.OpNotifyRouteUpdate, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sysRes}, m.routeUpdate),
		module.Typed(module.OpDef{Op: api.OpNotifyRouteDelete, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: sysRes}, m.routeDelete),
		module.Typed(module.OpDef{Op: api.OpNotifyRoutePreview, Meta: authMeta, Effect: module.Read, Resource: sysRes}, m.routePreview),
		module.Typed(module.OpDef{Op: api.OpNotifySilenceCreate, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sysRes}, m.silenceCreate),
		module.Typed(module.OpDef{Op: api.OpNotifySilenceList, Meta: authMeta, Effect: module.Read, Resource: sysRes}, m.silenceList),
		module.Typed(module.OpDef{Op: api.OpNotifySilenceGet, Meta: authMeta, Effect: module.Read, Resource: sysRes}, m.silenceGet),
		module.Typed(module.OpDef{Op: api.OpNotifySilenceUpdate, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sysRes}, m.silenceUpdate),
		module.Typed(module.OpDef{Op: api.OpNotifySilenceDelete, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: sysRes}, m.silenceDelete),
		module.Typed(module.OpDef{Op: api.OpNotifyInhibitCreate, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sysRes}, m.inhibitCreate),
		module.Typed(module.OpDef{Op: api.OpNotifyInhibitList, Meta: authMeta, Effect: module.Read, Resource: sysRes}, m.inhibitList),
		module.Typed(module.OpDef{Op: api.OpNotifyInhibitGet, Meta: authMeta, Effect: module.Read, Resource: sysRes}, m.inhibitGet),
		module.Typed(module.OpDef{Op: api.OpNotifyInhibitUpdate, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sysRes}, m.inhibitUpdate),
		module.Typed(module.OpDef{Op: api.OpNotifyInhibitDelete, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: sysRes}, m.inhibitDelete),
		module.Typed(module.OpDef{Op: api.OpNotifyDeliveryList, Meta: authMeta, Effect: module.Read, Resource: sysRes}, m.deliveryList),
		module.Typed(module.OpDef{Op: api.OpNotifyDeliveryGet, Meta: authMeta, Effect: module.Read, Resource: sysRes}, m.deliveryGet),
		module.Typed(module.OpDef{Op: api.OpNotifyDeliveryReplay, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sysRes}, m.deliveryReplay),
		module.Typed(module.OpDef{Op: api.OpNotifyDeliveryDiscard, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: sysRes}, m.deliveryDiscard),
	}
}

func (m *Module) log() *slog.Logger {
	if m.Log == nil {
		return slog.Default()
	}
	return m.Log
}

func (m *Module) newID() string {
	if m.Env.IDs != nil {
		return m.Env.IDs.New()
	}
	return fmt.Sprintf("nid-%d-%d", m.Env.Now().UnixNano(), m.jitterSeq.Add(1))
}

func (m *Module) recordSignalMetric(origin dn.SignalOrigin) {
	m.ensureInit()
	m.metricsMu.Lock()
	m.signalCounts[string(origin)]++
	m.metricsMu.Unlock()
}

func (m *Module) recordDeliveryMetric(kind dn.ChannelKind, outcome string) {
	m.ensureInit()
	m.metricsMu.Lock()
	m.deliveryCounts[[2]string{string(kind), outcome}]++
	m.metricsMu.Unlock()
}

// Emit is the single unified producer entry point implementing module.Notifier.
// It validates sig, updates the inbox and signal state atomically inside one
// Store.Write transaction, and enqueues outbound deliveries for enabled channels
// (unless the topic is anti-loop or the signal is a replay/resolved absorption).
func (m *Module) Emit(ctx context.Context, sig dn.AlertSignal) error {
	m.ensureInit()
	if err := sig.Validate(); err != nil {
		m.log().Error("alert signal refused", "topic", sig.Topic, "err", err)
		return nil
	}

	now := m.Env.Now().Unix()
	origin := sig.EffectiveOrigin()
	state := sig.EffectiveState()
	fp := sig.EffectiveFingerprint()
	m.recordSignalMetric(origin)

	if state == dn.StateResolved {
		err := m.emitResolved(ctx, sig, fp, now)
		if err == nil && m.IsSpokeMode != nil && m.IsSpokeMode(ctx) {
			_ = m.BufferForSpoke(ctx, sig)
		}
		return err
	}

	occurredAt := sig.OccurredAt
	if occurredAt <= 0 {
		occurredAt = now
	}
	d := sig.Draft()
	antiLoop := dn.IsAntiLoopTopic(d.Topic)
	isSpoke := m.IsSpokeMode != nil && m.IsSpokeMode(ctx)
	groupKey := groupKeyFor(sig, fp)

	var deliveryIDs []string
	err := m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
		_, status, err := tx.UpsertNotification(dn.Notification{
			Draft:     d,
			CreatedAt: now,
			LastAt:    now,
			EventKey:  sig.EventKey,
		})
		if err != nil || status == port.NotifyReplay {
			return err
		}
		if antiLoop || isSpoke {
			return nil
		}

		// Cardinality guard on new active firing signals.
		nodeActive, globalActive, err := tx.CountActiveSignals(sig.NodeID)
		if err != nil {
			return err
		}
		if globalActive >= MaxActiveSignalsGlobal || (sig.NodeID != "" && nodeActive >= MaxActiveSignalsPerNode) {
			m.log().Warn("active signal cap reached; inbox saved, outbound skipped",
				"node_id", sig.NodeID, "node_active", nodeActive, "global_active", globalActive)
			return nil
		}

		rec, becameActive, err := tx.UpsertSignal(dn.SignalRecord{
			ID:          m.newID(),
			Origin:      origin,
			NodeID:      sig.NodeID,
			Topic:       d.Topic,
			Severity:    d.Severity,
			State:       dn.StateFiring,
			Fingerprint: fp,
			DedupeKey:   d.DedupeKey,
			Subject:     d.Subject,
			Title:       d.Title,
			Body:        d.Body,
			Labels:      sig.Labels,
			OccurredAt:  occurredAt,
			ReceivedAt:  now,
		})
		if err != nil {
			return err
		}

		shouldDeliver := status == port.NotifyInserted || becameActive || sig.Remind
		if !shouldDeliver {
			return nil
		}

		ids, err := m.routeAndEnqueueLocked(tx, rec, groupKey, now)
		if err != nil {
			return err
		}
		deliveryIDs = append(deliveryIDs, ids...)
		return nil
	})
	if err != nil {
		m.log().Error("alert signal not stored", "topic", sig.Topic, "err", err)
		return err
	}

	// When running as a Spoke (!isLocal), coalesce into the 3-table forward outbox ONLY (no local delivery).
	if isSpoke {
		_ = m.BufferForSpoke(ctx, sig)
		return nil
	}

	// Nudge background delivery worker asynchronously (never block Emit with network I/O).
	if len(deliveryIDs) > 0 && m.GroupWait <= 0 {
		m.wakeWorker()
	}
	return nil
}

func (m *Module) emitResolved(ctx context.Context, sig dn.AlertSignal, fp string, now int64) error {
	dedupeKey := sig.DedupeKey
	if dedupeKey == "" {
		dedupeKey = fp
	}
	return m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
		if dedupeKey != "" {
			if _, err := tx.ResolveNotifications(dedupeKey, now); err != nil {
				return err
			}
		}
		if fp == "" {
			return nil
		}
		rec, changed, err := tx.ResolveSignalByFingerprint(fp, now)
		if err != nil || !changed {
			return err
		}
		groupKey := groupKeyFor(sig, fp)
		if groupKey == "" {
			groupKey = rec.Fingerprint
		}
		// Cancel unsent deliveries for this signal (including custom GroupBy) and reset empty groups/escalations.
		_, err = tx.CancelUnsentSignalDeliveries(rec.ID, groupKey, "resolved before initial delivery", now)
		return err
	})
}

func groupKeyFor(sig dn.AlertSignal, fp string) string {
	if fp != "" {
		return fp
	}
	if sig.Topic != "" {
		if sig.NodeID != "" {
			return sig.Topic + ":" + sig.NodeID
		}
		return sig.Topic
	}
	return ""
}

func (m *Module) reader(c *module.Call) port.NotifyReader {
	var roles []string
	var admin bool
	if m.Summary != nil {
		roles, admin, _ = m.Summary(c.Ctx, c.Caller)
	}
	return port.NotifyReader{User: c.Caller.User, Roles: roles, Admin: admin}
}

// Unread counts the subject's unread notifications (for whoami).
func (in *Inbox) Unread(ctx context.Context, s module.Caller, roles []string, admin bool) int64 {
	var unread int64
	_ = in.Store.Read(ctx, func(tx Repo) error {
		var err error
		_, unread, err = tx.CountNotifications(port.NotifyReader{User: s.User, Roles: roles, Admin: admin})
		return err
	})
	return unread
}

func audience(a dn.Audience) string {
	if a.Kind == dn.Admins {
		return "admins"
	}
	return string(a.Kind) + ":" + a.Value
}

func (m *Module) list(c module.TypedCall[api.NotifyListParams]) (any, error) {
	p := c.Params
	f := port.NotifyFilter{UnreadOnly: p.UnreadOnly, Topic: p.Topic, Severity: p.Severity, BeforeID: p.BeforeID, Limit: p.Limit}
	switch {
	case f.Limit == 0:
		f.Limit = 50
	case f.Limit < 0 || f.Limit > 200:
		return nil, fault.User(fault.Invalid, "err.detail.notify.limit_must_be_1_200", nil, "limit must be 1..200")
	}
	if f.Severity != "" && f.Severity != string(dn.Info) && f.Severity != string(dn.Warn) && f.Severity != string(dn.Error) && f.Severity != string(dn.Critical) {
		return nil, fault.User(fault.Invalid, "err.detail.notify.severity_info_warning_error", nil, "severity must be info, warning, error or critical")
	}
	if len(f.Topic) > 64 || strings.ContainsAny(f.Topic, " \t\n") {
		return nil, fault.User(fault.Invalid, "err.detail.notify.bad_topic", nil, "bad topic")
	}
	res := api.NotifyListResult{Notifications: []api.NotificationInfo{}}
	r := m.reader(c.Call)
	err := m.Store.Read(c.Ctx, func(tx Repo) error {
		vs, err := tx.ListNotifications(r, f)
		for _, v := range vs {
			res.Notifications = append(res.Notifications, api.NotificationInfo{ID: v.ID, NodeID: v.NodeID, Topic: v.Topic, Severity: string(v.Severity),
				Subject: v.Subject, Title: api.Text(v.Title), Body: api.Text(v.Body), Audience: audience(v.Audience), Count: v.Count,
				CreatedAt: v.CreatedAt, LastAt: v.LastAt, Read: v.Read, ReadAt: v.ReadAt})
		}
		return err
	})
	return res, err
}

func (m *Module) count(c module.TypedCall[api.Empty]) (any, error) {
	var res api.NotifyCountResult
	r := m.reader(c.Call)
	err := m.Store.Read(c.Ctx, func(tx Repo) error {
		var err error
		res.Total, res.Unread, err = tx.CountNotifications(r)
		return err
	})
	return res, err
}

func (m *Module) mark(read bool) func(module.TypedCall[api.NotifyIDsParams]) (any, error) {
	return func(c module.TypedCall[api.NotifyIDsParams]) (any, error) {
		p := c.Params
		if len(p.IDs) == 0 || len(p.IDs) > 500 {
			return nil, fault.User(fault.Invalid, "err.detail.notify.give_1_500_notification_ids", nil, "give 1..500 notification ids")
		}
		var res api.NotifyMarkResult
		r := m.reader(c.Call)
		err := m.Store.Write(c.Ctx, func(tx Repo) error {
			var err error
			if read {
				res.Changed, err = tx.MarkRead(r, p.IDs, m.Env.Now().Unix())
			} else {
				res.Changed, err = tx.MarkUnread(r, p.IDs)
			}
			return err
		})
		return res, err
	}
}

func (m *Module) markAll(c module.TypedCall[api.Empty]) (any, error) {
	var res api.NotifyMarkResult
	r := m.reader(c.Call)
	err := m.Store.Write(c.Ctx, func(tx Repo) error {
		var err error
		res.Changed, err = tx.MarkAllRead(r, m.Env.Now().Unix())
		return err
	})
	return res, err
}

// Prune drops notifications past the retention.
func (m *Module) Prune(ctx context.Context) error {
	cutoff := m.Env.Now().Add(-Retention).Unix()
	return m.Store.Write(ctx, func(tx Repo) error {
		if _, err := tx.PruneNotifications(cutoff); err != nil {
			return err
		}
		_, err := tx.PruneSignals(cutoff)
		return err
	})
}

// Run processes durable channel deliveries (poll + async wake signal) and prunes once a day until ctx ends.
func (m *Module) Run(ctx context.Context) {
	m.ensureInit()
	go func() {
		ticker := time.NewTicker(deliveryPollInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-m.wakeCh:
			case <-ticker.C:
			}
			if err := m.ProcessDeliveries(ctx); err != nil && ctx.Err() == nil {
				m.log().Error("notification delivery worker", "err", err)
			}
		}
	}()
	periodic.Run(ctx, 24*time.Hour, func(ctx context.Context) {
		if err := m.Prune(ctx); err != nil && ctx.Err() == nil {
			m.log().Error("notification prune", "err", err)
		}
	})
}

// renderText translates a notify.Text catalog key for locale (defaulting to en).
func renderText(locale string, t dn.Text) string {
	if t.Key == "" {
		return ""
	}
	lang := locale
	if lang == "" {
		lang = "en"
	}
	return i18n.For(lang).T(t.Key, t.Args)
}

// NotifyMetrics returns a bounded-cardinality snapshot for /metrics.
func (m *Module) NotifyMetrics(ctx context.Context) MetricsSnapshot {
	m.ensureInit()
	snap := MetricsSnapshot{
		QueueByState:    map[string]int64{},
		Deliveries:      map[[2]string]int64{},
		CircuitState:    map[string]int{},
		SignalsByOrigin: map[string]int64{},
	}
	if m.Store != nil {
		var stats dn.PipelineStats
		var channels []dn.Channel
		var lagMax, overflowNodes int64
		_ = m.Store.Read(ctx, func(tx Repo) error {
			var err error
			stats, err = tx.PipelineStatus()
			if err == nil {
				channels, err = tx.ListChannels()
			}
			if err == nil {
				lagMax, overflowNodes, err = tx.SpokeMetricsSummary()
			}
			return err
		})
		snap.SpokeLagMax = lagMax
		snap.SpokeOverflowNodes = overflowNodes
		for st, cnt := range stats.QueueByState {
			snap.QueueByState[string(st)] = cnt
		}
		snap.DeadCount = stats.DeadCount
		now := m.Env.Now()
		for _, ch := range channels {
			st := int(m.breaker.State(ch.ID, now))
			if st > snap.CircuitState[string(ch.Kind)] {
				snap.CircuitState[string(ch.Kind)] = st
			}
		}
	}
	m.metricsMu.Lock()
	for k, v := range m.deliveryCounts {
		snap.Deliveries[k] = v
	}
	for k, v := range m.signalCounts {
		snap.SignalsByOrigin[k] = v
	}
	m.metricsMu.Unlock()
	return snap
}
