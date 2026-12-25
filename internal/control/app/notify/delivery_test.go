package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/outbox"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

type fakeIDs struct {
	mu sync.Mutex
	n  int
}

func (g *fakeIDs) New() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.n++
	return fmt.Sprintf("id-%d", g.n)
}

func (g *fakeIDs) Token() string       { return g.New() }
func (g *fakeIDs) Secret(n int) []byte { return make([]byte, n) }

type memStore struct {
	port.NotificationRepo
	mu         sync.Mutex
	nextNotif  int64
	notifs     map[int64]dn.Notification
	events     map[string]int64
	channels   map[string]dn.Channel
	signals    map[string]dn.SignalRecord
	groups     map[string]int64 // group_key -> last_sent_at
	deliveries map[string]dn.DeliveryRecord
	attempts   []dn.DeliveryAttempt
}

func newMemStore() *memStore {
	return &memStore{
		notifs:     map[int64]dn.Notification{},
		events:     map[string]int64{},
		channels:   map[string]dn.Channel{},
		signals:    map[string]dn.SignalRecord{},
		groups:     map[string]int64{},
		deliveries: map[string]dn.DeliveryRecord{},
	}
}

func (s *memStore) Read(_ context.Context, fn func(Repo) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fn(s)
}

func (s *memStore) Write(_ context.Context, fn func(Repo) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fn(s)
}

func (s *memStore) UpsertNotification(n dn.Notification) (dn.Notification, port.NotifyUpsert, error) {
	if n.EventKey != "" {
		if id, ok := s.events[n.EventKey]; ok {
			n.ID = id
			return n, port.NotifyReplay, nil
		}
	}
	if n.DedupeKey != "" {
		for id, cur := range s.notifs {
			if cur.DedupeKey == n.DedupeKey {
				cur.Count++
				cur.LastAt = n.LastAt
				cur.Severity = n.Severity
				cur.Title = n.Title
				cur.Body = n.Body
				s.notifs[id] = cur
				if n.EventKey != "" {
					s.events[n.EventKey] = id
				}
				return cur, port.NotifyUpdated, nil
			}
		}
	}
	s.nextNotif++
	n.ID = s.nextNotif
	n.Count = 1
	s.notifs[n.ID] = n
	if n.EventKey != "" {
		s.events[n.EventKey] = n.ID
	}
	return n, port.NotifyInserted, nil
}

func (s *memStore) ListNotifications(port.NotifyReader, port.NotifyFilter) ([]port.NotifyView, error) {
	return nil, nil
}
func (s *memStore) CountNotifications(port.NotifyReader) (int64, int64, error) {
	return int64(len(s.notifs)), int64(len(s.notifs)), nil
}
func (s *memStore) MarkRead(port.NotifyReader, []int64, int64) (int64, error) { return 0, nil }
func (s *memStore) MarkUnread(port.NotifyReader, []int64) (int64, error)      { return 0, nil }
func (s *memStore) MarkAllRead(port.NotifyReader, int64) (int64, error)       { return 0, nil }
func (s *memStore) PruneNotifications(int64) (int64, error)                   { return 0, nil }
func (s *memStore) ResolveNotifications(string, int64) (int64, error)         { return 1, nil }

func (s *memStore) CreateChannel(ch dn.Channel) error { s.channels[ch.ID] = ch; return nil }
func (s *memStore) GetChannel(id string) (dn.Channel, bool, error) {
	ch, ok := s.channels[id]
	return ch, ok, nil
}
func (s *memStore) GetChannelByName(name string) (dn.Channel, bool, error) {
	for _, ch := range s.channels {
		if ch.Name == name {
			return ch, true, nil
		}
	}
	return dn.Channel{}, false, nil
}
func (s *memStore) ListChannels() ([]dn.Channel, error) {
	out := make([]dn.Channel, 0, len(s.channels))
	for _, ch := range s.channels {
		out = append(out, ch)
	}
	return out, nil
}
func (s *memStore) ListEnabledChannels() ([]dn.Channel, error) {
	var out []dn.Channel
	for _, ch := range s.channels {
		if ch.Enabled {
			out = append(out, ch)
		}
	}
	return out, nil
}
func (s *memStore) UpdateChannel(ch dn.Channel) error { s.channels[ch.ID] = ch; return nil }
func (s *memStore) DeleteChannel(id string) (bool, error) {
	_, ok := s.channels[id]
	delete(s.channels, id)
	return ok, nil
}

func (s *memStore) UpsertSignal(sig dn.SignalRecord) (dn.SignalRecord, bool, error) {
	if sig.Fingerprint != "" {
		for id, cur := range s.signals {
			if cur.Fingerprint == sig.Fingerprint {
				wasResolved := cur.State == dn.StateResolved
				cur.State = dn.StateFiring
				cur.Severity = sig.Severity
				cur.RepeatCount++
				if wasResolved {
					cur.FlapCount++
				}
				s.signals[id] = cur
				return cur, wasResolved, nil
			}
		}
	}
	s.signals[sig.ID] = sig
	return sig, true, nil
}

func (s *memStore) ResolveSignalByFingerprint(fp string, resolvedAt int64) (dn.SignalRecord, bool, error) {
	for id, cur := range s.signals {
		if cur.Fingerprint == fp && cur.State == dn.StateFiring {
			cur.State = dn.StateResolved
			cur.ResolvedAt = resolvedAt
			s.signals[id] = cur
			return cur, true, nil
		}
	}
	return dn.SignalRecord{}, false, nil
}

func (s *memStore) GetSignal(id string) (dn.SignalRecord, bool, error) {
	sig, ok := s.signals[id]
	return sig, ok, nil
}

func (s *memStore) CountActiveSignals(nodeID string) (int64, int64, error) {
	var nodeC, globC int64
	for _, sig := range s.signals {
		if sig.State == dn.StateFiring && sig.Fingerprint != "" {
			globC++
			if nodeID != "" && sig.NodeID == nodeID {
				nodeC++
			}
		}
	}
	return nodeC, globC, nil
}

func (s *memStore) UpsertGroup(groupKey string, _, _, _ int64) (bool, error) {
	return s.groups[groupKey] > 0, nil
}
func (s *memStore) MarkGroupSent(groupKey string, now int64) error {
	s.groups[groupKey] = now
	return nil
}
func (s *memStore) PruneSignals(int64) (int64, error)                       { return 0, nil }
func (s *memStore) ForwardPendingCounts(int64, int64) (int64, int64, error) { return 0, 0, nil }
func (s *memStore) FirstFiringSignalInGroup(string) (dn.SignalRecord, bool, error) {
	return dn.SignalRecord{}, false, nil
}
func (s *memStore) CancelUnsentSignalDeliveries(signalID, defaultGroupKey, reason string, now int64) (int64, error) {
	var n int64
	for id, d := range s.deliveries {
		if d.SignalID == signalID && (d.State == dn.DeliveryQueued || d.State == dn.DeliveryFailed) {
			d.State = dn.DeliveryCancelled
			d.LastError = reason
			d.UpdatedAt = now
			s.deliveries[id] = d
			n++
		}
	}
	return n, nil
}

func (s *memStore) EnqueueDelivery(d dn.DeliveryRecord) error { s.deliveries[d.ID] = d; return nil }
func (s *memStore) ListDueDeliveries(now int64, limit int) ([]dn.DeliveryRecord, error) {
	var out []dn.DeliveryRecord
	for _, d := range s.deliveries {
		due := ((d.State == dn.DeliveryQueued || d.State == dn.DeliveryFailed) && d.NextAttemptAt <= now) ||
			(d.State == dn.DeliveryLeased && d.LeaseUntil <= now)
		if due {
			out = append(out, d)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}
func (s *memStore) ClaimDelivery(id, leaseToken string, now, leaseUntil int64) (bool, error) {
	d, ok := s.deliveries[id]
	if !ok {
		return false, nil
	}
	due := ((d.State == dn.DeliveryQueued || d.State == dn.DeliveryFailed) && d.NextAttemptAt <= now) ||
		(d.State == dn.DeliveryLeased && d.LeaseUntil <= now)
	if !due {
		return false, nil
	}
	d.State = dn.DeliveryLeased
	d.LeaseToken = leaseToken
	d.LeaseUntil = leaseUntil
	d.UpdatedAt = now
	s.deliveries[id] = d
	return true, nil
}
func (s *memStore) CompleteDelivery(id, leaseToken string, state dn.DeliveryState, lastErr string, nextAttemptAt int64, attempt int, now int64) (bool, error) {
	d, ok := s.deliveries[id]
	if !ok || d.LeaseToken != leaseToken {
		return false, nil
	}
	d.State = state
	d.LastError = lastErr
	d.NextAttemptAt = nextAttemptAt
	d.Attempt = attempt
	d.LeaseToken = ""
	d.LeaseUntil = 0
	d.UpdatedAt = now
	s.deliveries[id] = d
	return true, nil
}
func (s *memStore) CancelDelivery(id, leaseToken, reason string, now int64) (bool, error) {
	d, ok := s.deliveries[id]
	if !ok || d.LeaseToken != leaseToken {
		return false, nil
	}
	d.State = dn.DeliveryCancelled
	d.LastError = reason
	d.LeaseToken = ""
	d.LeaseUntil = 0
	d.UpdatedAt = now
	s.deliveries[id] = d
	return true, nil
}
func (s *memStore) RecordAttempt(a dn.DeliveryAttempt) error {
	s.attempts = append(s.attempts, a)
	return nil
}
func (s *memStore) EnqueueOutbox(_ outbox.Record) error { return nil }
func (s *memStore) PipelineStatus() (dn.PipelineStats, error) {
	st := dn.PipelineStats{
		QueueByState:   map[dn.DeliveryState]int64{},
		ChannelsByKind: map[dn.ChannelKind][2]int64{},
	}
	for _, d := range s.deliveries {
		st.QueueByState[d.State]++
		if d.State == dn.DeliveryDead {
			st.DeadCount++
		}
	}
	for _, sig := range s.signals {
		if sig.State == dn.StateFiring {
			st.ActiveSignals++
		}
	}
	for _, ch := range s.channels {
		pair := st.ChannelsByKind[ch.Kind]
		pair[0]++
		if ch.Enabled {
			pair[1]++
		}
		st.ChannelsByKind[ch.Kind] = pair
	}
	return st, nil
}

type stubSender struct {
	mu    sync.Mutex
	calls int
	err   error
	got   []dn.DeliveryMessage
}

func (*stubSender) Kind() dn.ChannelKind { return dn.ChannelWebhook }
func (s *stubSender) Send(_ context.Context, _ dn.Channel, _ []byte, msg dn.DeliveryMessage) (port.SendResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	s.got = append(s.got, msg)
	if s.err != nil {
		return port.SendResult{StatusCode: 503}, s.err
	}
	return port.SendResult{StatusCode: 200}, nil
}

func TestChannelCRUDWriteOnlySecretAndRateLimitedTest(t *testing.T) {
	clk := hostfake.NewClock(time.Unix(1766480000, 0))
	st := newMemStore()
	snd := &stubSender{}
	m := &Module{
		Env:     module.Env{Clock: clk, IDs: &fakeIDs{}},
		Store:   st,
		Sealer:  &hostfake.Sealer{},
		Senders: map[dn.ChannelKind]port.ChannelSender{dn.ChannelWebhook: snd},
	}

	raw, err := m.channelCreate(module.TypedCall[api.NotifyChannelCreateParams]{
		Call: &module.Call{Ctx: context.Background()},
		Params: &api.NotifyChannelCreateParams{
			Name:   "ops-hook",
			Kind:   "webhook",
			Config: json.RawMessage(`{"url":"https://hooks.example.com/alert"}`),
			Secret: json.RawMessage(`{"signing_secret":"my-secret"}`),
		},
	})
	if err != nil {
		t.Fatalf("channelCreate: %v", err)
	}
	info := raw.(api.NotifyChannelInfo)
	if !info.HasSecret || !info.Enabled {
		t.Fatalf("expected HasSecret=true Enabled=true, got %+v", info)
	}

	// Empty Kind or empty Config must be rejected (zero legacy fallback).
	if _, err := m.channelCreate(module.TypedCall[api.NotifyChannelCreateParams]{
		Call:   &module.Call{Ctx: context.Background()},
		Params: &api.NotifyChannelCreateParams{Name: "no-kind", Config: json.RawMessage(`{"url":"https://hooks.example.com/a"}`)},
	}); err == nil {
		t.Fatalf("expected error when Kind is omitted")
	}
	if _, err := m.channelCreate(module.TypedCall[api.NotifyChannelCreateParams]{
		Call:   &module.Call{Ctx: context.Background()},
		Params: &api.NotifyChannelCreateParams{Name: "no-cfg", Kind: "webhook"},
	}); err == nil {
		t.Fatalf("expected error when Config is omitted")
	}

	// Update with empty Secret must preserve the existing sealed secret.
	rawUpd, err := m.channelUpdate(module.TypedCall[api.NotifyChannelUpdateParams]{
		Call: &module.Call{Ctx: context.Background()},
		Params: &api.NotifyChannelUpdateParams{
			ID:   info.ID,
			Name: "ops-hook-renamed",
		},
	})
	if err != nil {
		t.Fatalf("channelUpdate: %v", err)
	}
	if !rawUpd.(api.NotifyChannelInfo).HasSecret {
		t.Fatalf("write-only secret was unexpectedly cleared on update")
	}

	// Test endpoint works up to burst (3) and then rate-limits the 4th immediate call.
	for i := range 3 {
		res, err := m.channelTest(module.TypedCall[api.NotifyChannelIDParams]{Call: &module.Call{Ctx: context.Background()}, Params: &api.NotifyChannelIDParams{ID: info.ID}})
		if err != nil || !res.(api.NotifyChannelTestResult).OK {
			t.Fatalf("test %d failed: res=%+v err=%v", i, res, err)
		}
	}
	if _, err := m.channelTest(module.TypedCall[api.NotifyChannelIDParams]{Call: &module.Call{Ctx: context.Background()}, Params: &api.NotifyChannelIDParams{ID: info.ID}}); err == nil {
		t.Fatalf("expected 4th immediate test call to be rate limited")
	}
}

func TestDeliveryDisabledChannelCancelsAndDeadLetterAntiLoop(t *testing.T) {
	clk := hostfake.NewClock(time.Unix(1766480000, 0))
	st := newMemStore()
	snd := &stubSender{err: &dn.DeliveryError{StatusCode: 400, Permanent: true, Err: errors.New("bad request")}}
	m := &Module{
		Env:     module.Env{Clock: clk, IDs: &fakeIDs{}},
		Store:   st,
		Sealer:  &hostfake.Sealer{},
		Senders: map[dn.ChannelKind]port.ChannelSender{dn.ChannelWebhook: snd},
	}

	ch := dn.Channel{
		ID:      "ch-1",
		Name:    "ops",
		Kind:    dn.ChannelWebhook,
		Enabled: true,
		Config:  dn.WebhookConfig{URL: "https://hooks.example.com/a"},
	}
	_ = st.CreateChannel(ch)

	// Emit critical signal -> permanent 400 -> dead + anti-loop inbox notification (no 2nd delivery!).
	if err := m.Emit(context.Background(), dn.AlertSignal{
		Origin:      dn.OriginLocal,
		NodeID:      "edge-1",
		Topic:       "node.offline",
		Severity:    dn.Critical,
		State:       dn.StateFiring,
		Fingerprint: "sentinel:edge-1:online",
		DedupeKey:   "sentinel:edge-1:online",
		Subject:     "edge-1",
		Title:       dn.T("notify.node.offline.title", "node", "edge-1"),
		Audience:    dn.Audience{Kind: dn.Admins},
	}); err != nil {
		t.Fatalf("Emit: %v", err)
	}

	if err := m.ProcessDeliveries(context.Background()); err != nil {
		t.Fatalf("ProcessDeliveries: %v", err)
	}
	if snd.calls != 1 {
		t.Fatalf("expected exactly 1 delivery attempt (anti-loop prevents 2nd), got %d", snd.calls)
	}
	ps, err := st.PipelineStatus()
	if err != nil || ps.DeadCount != 1 {
		t.Fatalf("expected DeadCount=1, got %+v err=%v", ps, err)
	}

	// Disable channel before processing a queued delivery -> transitions to cancelled.
	m.GroupWait = 10 * time.Second
	_ = m.Emit(context.Background(), dn.AlertSignal{
		Origin:      dn.OriginLocal,
		Topic:       "node.disk",
		Severity:    dn.Warn,
		State:       dn.StateFiring,
		Fingerprint: "sentinel:edge-1:disk",
		DedupeKey:   "sentinel:edge-1:disk",
		Subject:     "edge-1",
		Title:       dn.T("notify.node.threshold.title", "node", "edge-1"),
		Audience:    dn.Audience{Kind: dn.Admins},
	})
	ch.Enabled = false
	_ = st.UpdateChannel(ch)
	clk.Advance(15 * time.Second)
	if err := m.ProcessDeliveries(context.Background()); err != nil {
		t.Fatalf("ProcessDeliveries: %v", err)
	}
	ps2, _ := st.PipelineStatus()
	if ps2.QueueByState[dn.DeliveryCancelled] != 1 {
		t.Fatalf("expected 1 cancelled delivery for disabled channel, got %+v", ps2.QueueByState)
	}
}

func TestTransientFiringResolvedAbsorbedBeforeSend(t *testing.T) {
	clk := hostfake.NewClock(time.Unix(1766480000, 0))
	st := newMemStore()
	snd := &stubSender{}
	m := &Module{
		Env:       module.Env{Clock: clk, IDs: &fakeIDs{}},
		Store:     st,
		Sealer:    &hostfake.Sealer{},
		Senders:   map[dn.ChannelKind]port.ChannelSender{dn.ChannelWebhook: snd},
		GroupWait: 30 * time.Second,
	}
	_ = st.CreateChannel(dn.Channel{
		ID: "ch-1", Name: "ops", Kind: dn.ChannelWebhook, Enabled: true,
		Config: dn.WebhookConfig{URL: "https://hooks.example.com/a"},
	})

	_ = m.Emit(context.Background(), dn.AlertSignal{
		Origin: dn.OriginLocal, Topic: "node.threshold", Severity: dn.Warn, State: dn.StateFiring,
		Fingerprint: "sentinel:n1:cpu", DedupeKey: "sentinel:n1:cpu", Subject: "n1",
		Title: dn.T("notify.node.threshold.title", "node", "n1"), Audience: dn.Audience{Kind: dn.Admins},
	})
	_ = m.Emit(context.Background(), dn.AlertSignal{
		Origin: dn.OriginLocal, State: dn.StateResolved, Fingerprint: "sentinel:n1:cpu", DedupeKey: "sentinel:n1:cpu",
	})

	clk.Advance(60 * time.Second)
	_ = m.ProcessDeliveries(context.Background())
	if snd.calls != 0 {
		t.Fatalf("transient resolved signal should have been absorbed with 0 sends, got %d", snd.calls)
	}
}

func (s *memStore) SpokeMetricsSummary() (int64, int64, error) { return 0, 0, nil }

func (s *memStore) ListRoutes() ([]dn.Route, error) {
	var chIDs []string
	for _, ch := range s.channels {
		chIDs = append(chIDs, ch.ID)
	}
	if len(chIDs) == 0 {
		return nil, nil
	}
	return []dn.Route{{ID: "test-default", Name: "default", Priority: 100, Enabled: true, ChannelIDs: chIDs}}, nil
}
func (s *memStore) ListSilences() ([]dn.Silence, error)         { return nil, nil }
func (s *memStore) ListInhibitRules() ([]dn.InhibitRule, error) { return nil, nil }
func (s *memStore) ListActiveSignals() ([]dn.SignalRecord, error) {
	var out []dn.SignalRecord
	for _, sig := range s.signals {
		if sig.State == dn.StateFiring {
			out = append(out, sig)
		}
	}
	return out, nil
}
func (s *memStore) ListDueEscalations(int64, int) ([]dn.GroupRecord, error) { return nil, nil }
func (s *memStore) CancelGroupEscalation(string, int64) error               { return nil }
func (s *memStore) ListDueRepeats(int64, int64, string, int) ([]dn.GroupRecord, error) {
	return nil, nil
}
func (s *memStore) ClaimGroupRepeat(string, int64, int64) (bool, error)  { return false, nil }
func (s *memStore) UpdateGroupRepeatInterval(string, int64, int64) error { return nil }
func (s *memStore) ResolveEmptyGroup(string, int64) error                { return nil }
