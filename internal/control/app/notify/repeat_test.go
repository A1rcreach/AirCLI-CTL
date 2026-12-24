package notify

import (
	"context"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/matcher"
)

type repeatGroupRow struct {
	state      string
	waitUntil  int64
	lastSentAt int64
	repeatSec  int64
	signalID   string
	updatedAt  int64
}

type repeatMemStore struct {
	*memStore
	routes   []dn.Route
	silences []dn.Silence
	rgroups  map[string]repeatGroupRow
}

func newRepeatMemStore() *repeatMemStore {
	return &repeatMemStore{
		memStore: newMemStore(),
		rgroups:  map[string]repeatGroupRow{},
	}
}

func (s *repeatMemStore) Read(_ context.Context, fn func(Repo) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fn(s)
}

func (s *repeatMemStore) Write(_ context.Context, fn func(Repo) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fn(s)
}

func (s *repeatMemStore) ListRoutes() ([]dn.Route, error)     { return s.routes, nil }
func (s *repeatMemStore) ListSilences() ([]dn.Silence, error) { return s.silences, nil }

func (s *repeatMemStore) UpsertGroup(groupKey string, waitUntil, repeatSec, now int64) (bool, error) {
	cur, ok := s.rgroups[groupKey]
	if !ok || cur.state == "resolved" {
		s.rgroups[groupKey] = repeatGroupRow{
			state:     "pending",
			waitUntil: waitUntil,
			repeatSec: repeatSec,
			updatedAt: now,
		}
		return false, nil
	}
	alreadySent := cur.lastSentAt > 0
	cur.state = "pending"
	cur.waitUntil = waitUntil
	cur.repeatSec = repeatSec
	cur.updatedAt = now
	s.rgroups[groupKey] = cur
	return alreadySent, nil
}

func (s *repeatMemStore) MarkGroupSent(groupKey string, now int64) error {
	if cur, ok := s.rgroups[groupKey]; ok {
		cur.state = "sent"
		cur.lastSentAt = now
		cur.updatedAt = now
		s.rgroups[groupKey] = cur
	}
	return nil
}

func (s *repeatMemStore) CancelUnsentSignalDeliveries(signalID, defaultGroupKey, reason string, now int64) (int64, error) {
	n, err := s.memStore.CancelUnsentSignalDeliveries(signalID, defaultGroupKey, reason, now)
	if err != nil {
		return n, err
	}
	if defaultGroupKey != "" {
		if _, ok, _ := s.FirstFiringSignalInGroup(defaultGroupKey); !ok {
			if cur, exists := s.rgroups[defaultGroupKey]; exists {
				cur.state = "resolved"
				cur.updatedAt = now
				s.rgroups[defaultGroupKey] = cur
			}
		}
	}
	return n, nil
}

func (s *repeatMemStore) FirstFiringSignalInGroup(groupKey string) (dn.SignalRecord, bool, error) {
	for _, d := range s.deliveries {
		if d.GroupKey != groupKey {
			continue
		}
		if sig, ok := s.signals[d.SignalID]; ok && sig.State == dn.StateFiring && sig.Fingerprint != "" {
			return sig, true, nil
		}
	}
	return dn.SignalRecord{}, false, nil
}

func (s *repeatMemStore) ListDueRepeats(now, afterDueAt int64, afterGroupKey string, limit int) ([]dn.GroupRecord, error) {
	var all []dn.GroupRecord
	for gk, g := range s.rgroups {
		dueAt := g.lastSentAt + g.repeatSec
		if g.state == "sent" && g.repeatSec > 0 && g.lastSentAt > 0 && dueAt <= now {
			if dueAt > afterDueAt || (dueAt == afterDueAt && gk > afterGroupKey) {
				all = append(all, dn.GroupRecord{
					GroupKey:      gk,
					WaitUntil:     g.waitUntil,
					LastSentAt:    g.lastSentAt,
					RepeatAfterAt: g.repeatSec,
					SignalID:      g.signalID,
					UpdatedAt:     g.updatedAt,
				})
			}
		}
	}
	sort.Slice(all, func(i, j int) bool {
		di := all[i].LastSentAt + all[i].RepeatAfterAt
		dj := all[j].LastSentAt + all[j].RepeatAfterAt
		if di != dj {
			return di < dj
		}
		return all[i].GroupKey < all[j].GroupKey
	})
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	return all, nil
}

func (s *repeatMemStore) UpdateGroupRepeatInterval(groupKey string, repeatSec, now int64) error {
	if g, ok := s.rgroups[groupKey]; ok && g.state == "sent" {
		g.repeatSec = repeatSec
		g.updatedAt = now
		s.rgroups[groupKey] = g
	}
	return nil
}

func (s *repeatMemStore) ClaimGroupRepeat(groupKey string, prevLastSentAt, now int64) (bool, error) {
	g, ok := s.rgroups[groupKey]
	if !ok || g.state != "sent" || g.repeatSec <= 0 || g.lastSentAt != prevLastSentAt || g.lastSentAt+g.repeatSec > now {
		return false, nil
	}
	g.lastSentAt = now
	g.updatedAt = now
	s.rgroups[groupKey] = g
	return true, nil
}

func (s *repeatMemStore) ResolveEmptyGroup(groupKey string, now int64) error {
	if g, ok := s.rgroups[groupKey]; ok && g.state == "sent" {
		g.state = "resolved"
		g.updatedAt = now
		s.rgroups[groupKey] = g
	}
	return nil
}

func setupRepeatHarness(t *testing.T, repeatSec int) (*Module, *repeatMemStore, *hostfake.Clock, *stubSender) {
	t.Helper()
	clk := hostfake.NewClock(time.Unix(1766500000, 0))
	st := newRepeatMemStore()
	snd := &stubSender{}
	_ = st.CreateChannel(dn.Channel{
		ID: "ch-1", Name: "ops", Kind: dn.ChannelWebhook, Enabled: true,
		Config: dn.WebhookConfig{URL: "https://hooks.example.com/repeat"},
	})
	st.routes = []dn.Route{{
		ID:                "r-1",
		Name:              "all",
		Priority:          10,
		Enabled:           true,
		ChannelIDs:        []string{"ch-1"},
		RepeatIntervalSec: repeatSec,
	}}
	m := &Module{
		Env:     module.Env{Clock: clk, IDs: &fakeIDs{}},
		Store:   st,
		Sealer:  &hostfake.Sealer{},
		Senders: map[dn.ChannelKind]port.ChannelSender{dn.ChannelWebhook: snd},
	}
	return m, st, clk, snd
}

func TestProcessRepeatsDisabledWhenZero(t *testing.T) {
	m, _, clk, snd := setupRepeatHarness(t, 0)
	ctx := context.Background()
	if err := m.Emit(ctx, dn.AlertSignal{
		Origin: dn.OriginLocal, Topic: "backup.run.failed", Severity: dn.Error, State: dn.StateFiring,
		Fingerprint: "backup:p1", DedupeKey: "backup:p1", Subject: "p1",
		Title: dn.T("notify.backup.run.failed.title", "policy", "p1"), Audience: dn.Audience{Kind: dn.Admins},
	}); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if err := m.ProcessDeliveries(ctx); err != nil {
		t.Fatalf("ProcessDeliveries: %v", err)
	}
	if snd.calls != 1 {
		t.Fatalf("initial sends = %d, want 1", snd.calls)
	}
	clk.Advance(24 * time.Hour)
	if err := m.ProcessDeliveries(ctx); err != nil {
		t.Fatalf("ProcessDeliveries after 24h: %v", err)
	}
	if snd.calls != 1 {
		t.Fatalf("sends with RepeatIntervalSec=0 = %d, want 1", snd.calls)
	}
}

func TestProcessRepeatsLifecycleSilenceAndResolve(t *testing.T) {
	m, st, clk, snd := setupRepeatHarness(t, 300)
	ctx := context.Background()
	if err := m.Emit(ctx, dn.AlertSignal{
		Origin: dn.OriginLocal, Topic: "backup.run.failed", Severity: dn.Error, State: dn.StateFiring,
		Fingerprint: "backup:p1", DedupeKey: "backup:p1", Subject: "p1",
		Title: dn.T("notify.backup.run.failed.title", "policy", "p1"), Audience: dn.Audience{Kind: dn.Admins},
	}); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if err := m.ProcessDeliveries(ctx); err != nil {
		t.Fatalf("initial ProcessDeliveries: %v", err)
	}
	if snd.calls != 1 {
		t.Fatalf("initial sends = %d, want 1", snd.calls)
	}

	// Not due yet at +299s.
	clk.Advance(299 * time.Second)
	if err := m.ProcessDeliveries(ctx); err != nil {
		t.Fatalf("ProcessDeliveries at 299s: %v", err)
	}
	if snd.calls != 1 {
		t.Fatalf("sends before interval = %d, want 1", snd.calls)
	}

	// Due at +300s -> sends 2nd time.
	clk.Advance(1 * time.Second)
	if err := m.ProcessDeliveries(ctx); err != nil {
		t.Fatalf("ProcessDeliveries at 300s: %v", err)
	}
	if snd.calls != 2 {
		t.Fatalf("sends at interval = %d, want 2", snd.calls)
	}

	// Silenced during next window -> skipped.
	now := clk.Now().Unix()
	st.mu.Lock()
	st.silences = []dn.Silence{{
		ID:       "sil-1",
		Matchers: []matcher.Spec{{Name: "topic", Op: matcher.OpEqual, Value: "backup.run.failed"}},
		StartsAt: now,
		EndsAt:   now + 600,
	}}
	st.mu.Unlock()
	clk.Advance(300 * time.Second)
	if err := m.ProcessDeliveries(ctx); err != nil {
		t.Fatalf("ProcessDeliveries while silenced: %v", err)
	}
	if snd.calls != 2 {
		t.Fatalf("sends while silenced = %d, want 2", snd.calls)
	}

	// Unsilence -> fires once elapsed.
	st.mu.Lock()
	st.silences = nil
	st.mu.Unlock()
	if err := m.ProcessDeliveries(ctx); err != nil {
		t.Fatalf("ProcessDeliveries after unsilence: %v", err)
	}
	if snd.calls != 3 {
		t.Fatalf("sends after unsilence = %d, want 3", snd.calls)
	}

	// Resolve signal -> immediately stops repeating forever.
	if err := m.Emit(ctx, dn.ResolveSignal("backup:p1")); err != nil {
		t.Fatalf("Emit resolve: %v", err)
	}
	clk.Advance(1000 * time.Second)
	if err := m.ProcessDeliveries(ctx); err != nil {
		t.Fatalf("ProcessDeliveries after resolve: %v", err)
	}
	if snd.calls != 3 {
		t.Fatalf("sends after resolve = %d, want 3", snd.calls)
	}
}

func TestProcessRepeatsConcurrentIdempotency(t *testing.T) {
	m, _, clk, snd := setupRepeatHarness(t, 60)
	ctx := context.Background()
	_ = m.Emit(ctx, dn.AlertSignal{
		Origin: dn.OriginLocal, Topic: "backup.run.failed", Severity: dn.Error, State: dn.StateFiring,
		Fingerprint: "backup:conc", DedupeKey: "backup:conc", Subject: "conc",
		Title: dn.T("notify.backup.run.failed.title", "policy", "conc"), Audience: dn.Audience{Kind: dn.Admins},
	})
	_ = m.ProcessDeliveries(ctx)
	if snd.calls != 1 {
		t.Fatalf("initial sends = %d, want 1", snd.calls)
	}

	clk.Advance(60 * time.Second)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = m.ProcessRepeats(ctx)
		}()
	}
	wg.Wait()

	// Process deliveries after 8 concurrent ProcessRepeats calls -> exactly 1 repeat!
	if err := m.ProcessDeliveries(ctx); err != nil {
		t.Fatalf("ProcessDeliveries: %v", err)
	}
	if snd.calls != 2 {
		t.Fatalf("concurrent repeat sends = %d, want 2 (1 initial + 1 repeat)", snd.calls)
	}
}

func TestProcessRepeatsDynamicRouteIntervalUpdates(t *testing.T) {
	m, st, clk, snd := setupRepeatHarness(t, 60)
	ctx := context.Background()

	if err := m.Emit(ctx, dn.AlertSignal{
		Origin: dn.OriginLocal, Topic: "backup.run.failed", Severity: dn.Error, State: dn.StateFiring,
		Fingerprint: "backup:dyn", DedupeKey: "backup:dyn", Subject: "dyn",
		Title: dn.T("notify.backup.run.failed.title", "policy", "dyn"), Audience: dn.Audience{Kind: dn.Admins},
	}); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	_ = m.ProcessDeliveries(ctx)
	if snd.calls != 1 {
		t.Fatalf("initial sends = %d, want 1", snd.calls)
	}

	// 1. Lengthen RepeatIntervalSec from 60 -> 300 before t+60.
	st.mu.Lock()
	st.routes[0].RepeatIntervalSec = 300
	st.mu.Unlock()

	clk.Advance(60 * time.Second)
	if err := m.ProcessDeliveries(ctx); err != nil {
		t.Fatalf("ProcessDeliveries at +60s: %v", err)
	}
	if snd.calls != 1 {
		t.Fatalf("sends at +60s after lengthening to 300s = %d, want 1 (must skip)", snd.calls)
	}
	st.mu.Lock()
	gotInterval := st.rgroups["backup:dyn"].repeatSec
	st.mu.Unlock()
	if gotInterval != 300 {
		t.Fatalf("DB repeat_interval_sec = %d, want 300", gotInterval)
	}

	// At +300s total, repeat fires.
	clk.Advance(240 * time.Second)
	if err := m.ProcessDeliveries(ctx); err != nil {
		t.Fatalf("ProcessDeliveries at +300s: %v", err)
	}
	if snd.calls != 2 {
		t.Fatalf("sends at +300s = %d, want 2", snd.calls)
	}

	// 2. Shorten RepeatIntervalSec from 300 -> 30, wait for next due and verify DB syncs to 30.
	st.mu.Lock()
	st.routes[0].RepeatIntervalSec = 30
	st.mu.Unlock()
	clk.Advance(300 * time.Second)
	if err := m.ProcessDeliveries(ctx); err != nil {
		t.Fatalf("ProcessDeliveries after shorten: %v", err)
	}
	if snd.calls != 3 {
		t.Fatalf("sends = %d, want 3", snd.calls)
	}
	st.mu.Lock()
	gotInterval = st.rgroups["backup:dyn"].repeatSec
	st.mu.Unlock()
	if gotInterval != 30 {
		t.Fatalf("DB repeat_interval_sec after shorten = %d, want 30", gotInterval)
	}
	// Next repeat should fire after just 30s!
	clk.Advance(30 * time.Second)
	if err := m.ProcessDeliveries(ctx); err != nil {
		t.Fatalf("ProcessDeliveries +30s: %v", err)
	}
	if snd.calls != 4 {
		t.Fatalf("sends +30s after shorten = %d, want 4", snd.calls)
	}

	// 3. Disable repeat (30 -> 0) -> syncs DB to 0 and never repeats again.
	st.mu.Lock()
	st.routes[0].RepeatIntervalSec = 0
	st.mu.Unlock()
	clk.Advance(30 * time.Second)
	if err := m.ProcessDeliveries(ctx); err != nil {
		t.Fatalf("ProcessDeliveries after set 0: %v", err)
	}
	if snd.calls != 4 {
		t.Fatalf("sends after set 0 = %d, want 4", snd.calls)
	}
	st.mu.Lock()
	gotInterval = st.rgroups["backup:dyn"].repeatSec
	st.mu.Unlock()
	if gotInterval != 0 {
		t.Fatalf("DB repeat_interval_sec after set 0 = %d, want 0", gotInterval)
	}
}

func TestProcessRepeatsNoStarvationBehindFiftySilencedGroups(t *testing.T) {
	m, st, clk, snd := setupRepeatHarness(t, 600)
	ctx := context.Background()

	// Create 60 silenced groups (earliest due) + 3 active groups behind them.
	for i := range 60 {
		key := "a-silenced-" + string(rune('a'+i/26)) + string(rune('a'+i%26))
		if err := m.Emit(ctx, dn.AlertSignal{
			Origin: dn.OriginLocal, Topic: "backup.misfire.skipped", Severity: dn.Warn, State: dn.StateFiring,
			Fingerprint: key, DedupeKey: key, Subject: key,
			Title: dn.T("notify.backup.misfire.skipped.title", "policy", key), Audience: dn.Audience{Kind: dn.Admins},
		}); err != nil {
			t.Fatalf("Emit silenced %d: %v", i, err)
		}
	}
	for i := range 3 {
		key := "z-active-" + string(rune('1'+i))
		if err := m.Emit(ctx, dn.AlertSignal{
			Origin: dn.OriginLocal, Topic: "backup.run.failed", Severity: dn.Error, State: dn.StateFiring,
			Fingerprint: key, DedupeKey: key, Subject: key,
			Title: dn.T("notify.backup.run.failed.title", "policy", key), Audience: dn.Audience{Kind: dn.Admins},
		}); err != nil {
			t.Fatalf("Emit active %d: %v", i, err)
		}
	}
	// Deliver all 63 initial notifications (advancing 65s between rate-limited batches, well under 600s repeat interval).
	for range 10 {
		if err := m.ProcessDeliveries(ctx); err != nil {
			t.Fatalf("initial ProcessDeliveries: %v", err)
		}
		if snd.calls >= 63 {
			break
		}
		clk.Advance(65 * time.Second)
	}
	if snd.calls != 63 {
		t.Fatalf("initial sends = %d, want 63", snd.calls)
	}

	// Silence the 60 backup.misfire.skipped groups.
	now := clk.Now().Unix()
	st.mu.Lock()
	st.silences = []dn.Silence{{
		ID:       "sil-misfire",
		Matchers: []matcher.Spec{{Name: "topic", Op: matcher.OpEqual, Value: "backup.misfire.skipped"}},
		StartsAt: now,
		EndsAt:   now + 3600,
	}}
	st.mu.Unlock()

	// Advance 600s: all 63 groups are due; cursor pagination must scan past all 60 silenced groups
	// and repeat all 3 active groups in a single ProcessRepeats tick.
	clk.Advance(600 * time.Second)
	if err := m.ProcessDeliveries(ctx); err != nil {
		t.Fatalf("ProcessDeliveries repeat pass: %v", err)
	}
	if snd.calls != 66 {
		t.Fatalf("sends after repeat pass = %d, want 66 (63 initial + 3 active repeats, zero starvation)", snd.calls)
	}
}
