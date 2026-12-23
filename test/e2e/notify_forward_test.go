package e2e_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/sqlite"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/wiring"
	dnode "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

type stepClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *stepClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *stepClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type noopSealer struct{}

func (noopSealer) Seal(_ port.Binding, b []byte) ([]byte, error) { return b, nil }
func (noopSealer) Open(_ port.Binding, b []byte) ([]byte, error) { return b, nil }
func (noopSealer) KeyID() string                                 { return "k1" }

type spySender struct {
	mu   sync.Mutex
	sent []dn.DeliveryMessage
}

func (s *spySender) Kind() dn.ChannelKind { return dn.ChannelWebhook }
func (s *spySender) Send(_ context.Context, _ dn.Channel, _ []byte, msg dn.DeliveryMessage) (port.SendResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, msg)
	return port.SendResult{StatusCode: 200}, nil
}
func (s *spySender) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sent)
}
func (s *spySender) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = nil
}

type forwardHarness struct {
	t        *testing.T
	hubPath  string
	hubStore *sqlite.DB
	hubMod   *notify.Module
	hubClk   *stepClock
	sender   *spySender

	spokeStore *sqlite.DB
	spokeMod   *notify.Module
	spokeClk   *stepClock
	nodeID     string
}

func newForwardHarness(t *testing.T, nodeID string) *forwardHarness {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "db")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	hubPath := filepath.Join(dir, "hub.db")
	hubDB, err := sqlite.Open(hubPath, "k1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hubDB.Close() })
	spokeDB, err := sqlite.Open(filepath.Join(dir, "spoke.db"), "k1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = spokeDB.Close() })

	hubClk := &stepClock{t: time.Unix(1_750_000_000, 0)}
	spokeClk := &stepClock{t: time.Unix(1_750_000_000, 0)}
	sender := &spySender{}

	hubMod := &notify.Module{
		Env:     module.Env{Clock: hubClk, IDs: ids.Random{Clock: hubClk}},
		Store:   wiring.View(hubDB, func(tx port.Tx) notify.Repo { return tx }),
		Sealer:  noopSealer{},
		Senders: map[dn.ChannelKind]port.ChannelSender{dn.ChannelWebhook: sender},
	}
	spokeMod := &notify.Module{
		Env:         module.Env{Clock: spokeClk, IDs: ids.Random{Clock: spokeClk}},
		Store:       wiring.View(spokeDB, func(tx port.Tx) notify.Repo { return tx }),
		Sealer:      noopSealer{},
		IsSpokeMode: func(context.Context) bool { return true },
	}

	// Register enrolled node on Hub with authoritative labels + one webhook channel.
	if err := hubDB.Write(context.Background(), func(tx port.Tx) error {
		if err := tx.NodePut(dnode.Node{
			ID:     nodeID,
			Name:   "edge-01",
			Status: dnode.StatusOnline,
			Labels: map[string]string{"env": "prod", "region": "us-east"},
		}); err != nil {
			return err
		}
		if err := tx.CreateChannel(dn.Channel{
			ID:        "ch-1",
			Name:      "ops",
			Kind:      dn.ChannelWebhook,
			Enabled:   true,
			Config:    dn.WebhookConfig{URL: "https://hooks.example.test/ops"},
			CreatedAt: hubClk.Now().Unix(),
			UpdatedAt: hubClk.Now().Unix(),
		}); err != nil {
			return err
		}
		return tx.CreateRoute(dn.Route{
			ID:         "rt-default",
			Name:       "default",
			Priority:   100,
			Enabled:    true,
			ChannelIDs: []string{"ch-1"},
			CreatedAt:  hubClk.Now().Unix(),
			UpdatedAt:  hubClk.Now().Unix(),
		})
	}); err != nil {
		t.Fatal(err)
	}

	return &forwardHarness{
		t:          t,
		hubPath:    hubPath,
		hubStore:   hubDB,
		hubMod:     hubMod,
		hubClk:     hubClk,
		sender:     sender,
		spokeStore: spokeDB,
		spokeMod:   spokeMod,
		spokeClk:   spokeClk,
		nodeID:     nodeID,
	}
}

type directReporter struct {
	hub    *notify.Module
	nodeID string
	calls  int
	onCall func(p *api.NodeNotifyReportParams)
}

func (r *directReporter) NotifyReport(ctx context.Context, p api.NodeNotifyReportParams) (api.NodeNotifyReportResult, error) {
	r.calls++
	p.NodeID = r.nodeID // mirrors SessionCall mTLS CN overwrite
	if r.onCall != nil {
		r.onCall(&p)
	}
	return r.hub.HandleSpokeReport(ctx, p)
}

func rawText(s string) dn.Text     { return dn.T("notify.service.drifted.title", "service", s) }
func rawAPIText(s string) api.Text { return api.T("notify.service.drifted.title", "service", s) }

func (h *forwardHarness) signalByFP(fp string) (dn.SignalRecord, bool) {
	h.t.Helper()
	db, err := sql.Open("sqlite", h.hubPath)
	if err != nil {
		h.t.Fatal(err)
	}
	defer db.Close()
	var s dn.SignalRecord
	var labelsJSON string
	err = db.QueryRow(
		`SELECT id, origin, node_id, topic, severity, state, fingerprint, labels_json, occurred_at, received_at, resolved_at, first_fired_at, last_resolved_at
		 FROM notify_signals WHERE fingerprint=? ORDER BY received_at DESC LIMIT 1`,
		fp,
	).Scan(&s.ID, &s.Origin, &s.NodeID, &s.Topic, &s.Severity, &s.State, &s.Fingerprint, &labelsJSON, &s.OccurredAt, &s.ReceivedAt, &s.ResolvedAt, &s.FirstFiredAt, &s.LastResolvedAt)
	if err == sql.ErrNoRows {
		return s, false
	}
	if err != nil {
		h.t.Fatal(err)
	}
	_ = json.Unmarshal([]byte(labelsJSON), &s.Labels)
	return s, true
}

// Scenario #4: firing -> firing coalesces repeat_count++ with ZERO new state_seq and ZERO RPC spam.
func TestForward_FiringToFiringCoalescing(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-a")
	ctx := context.Background()
	rep := &directReporter{hub: h.hubMod, nodeID: h.nodeID}

	sig := dn.AlertSignal{
		Topic:       "service.down",
		Severity:    dn.Error,
		State:       dn.StateFiring,
		Fingerprint: "svc:web",
		Subject:     "web",
		Title:       rawText("web down"),
		Audience:    dn.Audience{Kind: dn.Admins},
	}
	if err := h.spokeMod.Emit(ctx, sig); err != nil {
		t.Fatal(err)
	}
	if err := h.spokeMod.FlushToHub(ctx, rep); err != nil {
		t.Fatal(err)
	}
	callsAfterFirst := rep.calls

	// Emit 10 more identical firing signals: repeat_count++ only, NO new state_seq!
	for range 10 {
		if err := h.spokeMod.Emit(ctx, sig); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.spokeMod.FlushToHub(ctx, rep); err != nil {
		t.Fatal(err)
	}
	if rep.calls != callsAfterFirst {
		t.Fatalf("firing->firing produced extra RPC calls: got %d, want %d", rep.calls, callsAfterFirst)
	}

	var rec dn.ForwardActiveRecord
	_ = h.spokeStore.Read(ctx, func(tx port.Tx) error {
		rec, _, _ = tx.ForwardActiveGet("svc:web")
		return nil
	})
	if rec.RepeatCount != 11 {
		t.Fatalf("repeat_count = %d, want 11", rec.RepeatCount)
	}
}

// Scenario #3: Unacked firing -> resolved coalescing:
// - low-severity (< error) absorbed cleanly on edge (zero Hub rows)
// - error/critical reported as closed historical event without outbound paging
func TestForward_UnackedTransientCoalescing(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-b")
	ctx := context.Background()
	rep := &directReporter{hub: h.hubMod, nodeID: h.nodeID}

	// Low-severity warning fires then resolves before flush -> absorbed on edge.
	_ = h.spokeMod.Emit(ctx, dn.AlertSignal{
		Topic: "disk.warn", Severity: dn.Warn, State: dn.StateFiring,
		Fingerprint: "disk:warn", Subject: "sda", Title: rawText("disk warn"),
		Audience: dn.Audience{Kind: dn.Admins},
	})
	_ = h.spokeMod.Emit(ctx, dn.AlertSignal{
		Topic: "disk.warn", Severity: dn.Warn, State: dn.StateResolved,
		Fingerprint: "disk:warn", Subject: "sda", Title: rawText("disk ok"),
		Audience: dn.Audience{Kind: dn.Admins},
	})

	// High-severity error fires then resolves before flush -> reported as transient closed history, NO outbound!
	_ = h.spokeMod.Emit(ctx, dn.AlertSignal{
		Topic: "disk.err", Severity: dn.Error, State: dn.StateFiring,
		Fingerprint: "disk:err", Subject: "sdb", Title: rawText("disk error"),
		Audience: dn.Audience{Kind: dn.Admins},
	})
	_ = h.spokeMod.Emit(ctx, dn.AlertSignal{
		Topic: "disk.err", Severity: dn.Error, State: dn.StateResolved,
		Fingerprint: "disk:err", Subject: "sdb", Title: rawText("disk recovered"),
		Audience: dn.Audience{Kind: dn.Admins},
	})

	if err := h.spokeMod.FlushToHub(ctx, rep); err != nil {
		t.Fatal(err)
	}

	// Low-severity must NOT exist on Hub.
	if _, ok := h.signalByFP("spoke:node-b:disk:warn"); ok {
		t.Error("low-severity unacked transient should have been absorbed on edge")
	}
	sig, ok := h.signalByFP("spoke:node-b:disk:err")
	if !ok {
		t.Fatal("error unacked transient missing from Hub history")
	}
	if sig.State != dn.StateResolved || sig.FirstFiredAt == 0 || sig.LastResolvedAt == 0 {
		t.Errorf("unexpected transient history record: %+v", sig)
	}
	// Outbound webhook sender must NOT have been paged for the closed transient error!
	if h.sender.Count() != 0 {
		t.Fatalf("transient closed error triggered %d outbound pages, want 0", h.sender.Count())
	}
}

// Scenario #2: hub_epoch change + multi-batch (250 firing) keyset snapshot recovery
// without missing mid-snapshot transitions.
func TestForward_HubEpochMultiBatchKeysetSnapshot(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-snap")
	ctx := context.Background()

	// Buffer 250 firing fingerprints across 5 topics (60/topic quota allows 50 each).
	for i := range 250 {
		topic := fmt.Sprintf("svc.topic.%d", i%5)
		if err := h.spokeMod.Emit(ctx, dn.AlertSignal{
			Topic:       topic,
			Severity:    dn.Warn,
			State:       dn.StateFiring,
			Fingerprint: fmt.Sprintf("fp-%03d", i),
			Subject:     fmt.Sprintf("svc-%03d", i),
			Title:       rawText(fmt.Sprintf("alert %03d", i)),
			Audience:    dn.Audience{Kind: dn.Admins},
		}); err != nil {
			t.Fatal(err)
		}
	}

	var snapshotPages int
	midEmitted := false
	rep := &directReporter{
		hub:    h.hubMod,
		nodeID: h.nodeID,
		onCall: func(p *api.NodeNotifyReportParams) {
			if p.IsSnapshot {
				snapshotPages++
				if snapshotPages == 1 && !midEmitted {
					midEmitted = true
					// Emit a new transition MID-SNAPSHOT to verify incremental sync catches it!
					_ = h.spokeMod.Emit(ctx, dn.AlertSignal{
						Topic: "svc.mid", Severity: dn.Error, State: dn.StateFiring,
						Fingerprint: "zzz-mid-snapshot", Subject: "mid", Title: rawText("mid"),
						Audience: dn.Audience{Kind: dn.Admins},
					})
				}
			}
		},
	}

	// First flush triggers hub_epoch mismatch -> 3 keyset snapshot pages (100 + 100 + 50/51).
	if err := h.spokeMod.FlushToHub(ctx, rep); err != nil {
		t.Fatal(err)
	}
	if snapshotPages < 3 {
		t.Fatalf("expected >= 3 keyset snapshot pages for 250 items, got %d", snapshotPages)
	}

	// Verify Hub has all 250 + the mid-snapshot signal!
	_ = h.hubStore.Read(ctx, func(tx port.Tx) error {
		nodeActive, _, err := tx.CountActiveSignals(h.nodeID)
		if err != nil {
			t.Fatal(err)
		}
		if nodeActive < 251 {
			t.Fatalf("Hub active signals = %d, want >= 251", nodeActive)
		}
		if _, ok := h.signalByFP("spoke:node-snap:zzz-mid-snapshot"); !ok {
			t.Fatal("mid-snapshot signal was lost")
		}
		return nil
	})
}

// Scenario #1: spoke_epoch reset/rollback resolves old signals and triggers snapshot.
func TestForward_SpokeEpochReset(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-reset")
	ctx := context.Background()
	rep := &directReporter{hub: h.hubMod, nodeID: h.nodeID}

	_ = h.spokeMod.Emit(ctx, dn.AlertSignal{
		Topic: "svc.old", Severity: dn.Error, State: dn.StateFiring,
		Fingerprint: "old-fp", Subject: "old", Title: rawText("old"),
		Audience: dn.Audience{Kind: dn.Admins},
	})
	if err := h.spokeMod.FlushToHub(ctx, rep); err != nil {
		t.Fatal(err)
	}

	// Simulate Spoke DB wipe/reset (new spoke_epoch, fresh seq=1).
	_ = h.spokeMod.OnSpokeLeave(ctx)
	_ = h.spokeMod.Emit(ctx, dn.AlertSignal{
		Topic: "svc.new", Severity: dn.Error, State: dn.StateFiring,
		Fingerprint: "new-fp", Subject: "new", Title: rawText("new"),
		Audience: dn.Audience{Kind: dn.Admins},
	})
	if err := h.spokeMod.FlushToHub(ctx, rep); err != nil {
		t.Fatal(err)
	}

	oldSig, ok := h.signalByFP("spoke:node-reset:old-fp")
	if !ok || oldSig.State != dn.StateResolved {
		t.Fatalf("old signal should be resolved on spoke_epoch reset: ok=%v state=%s", ok, oldSig.State)
	}
	newSig, ok := h.signalByFP("spoke:node-reset:new-fp")
	if !ok || newSig.State != dn.StateFiring {
		t.Fatalf("new signal should be firing after spoke_epoch reset: ok=%v state=%s", ok, newSig.State)
	}
}

// Scenario #5 & #10: Poison-pill bad item in middle of batch + scope=hub / reserved topic rejection
// + authoritative Hub nodes.labels overwrite + notify.spoke.abuse inbox-only.
func TestForward_PoisonPillAndAbuseAndAuthoritativeLabels(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-pill")
	ctx := context.Background()

	// Handshake hub_epoch first.
	res0, err := h.hubMod.HandleSpokeReport(ctx, api.NodeNotifyReportParams{
		NodeID: h.nodeID, SpokeEpoch: "ep-1",
	})
	if err != nil || !res0.SnapshotRequired {
		t.Fatalf("expected initial snapshot_required: res=%+v err=%v", res0, err)
	}
	// Complete empty snapshot.
	if _, err := h.hubMod.HandleSpokeReport(ctx, api.NodeNotifyReportParams{
		NodeID: h.nodeID, SpokeEpoch: "ep-1", HubEpoch: res0.HubEpoch,
		IsSnapshot: true, SnapshotID: "s1", SnapshotDone: true,
	}); err != nil {
		t.Fatal(err)
	}

	// Send batch: [good seq=1, poison seq=2 (missing fp), abuse seq=3 (scope=hub), abuse seq=4 (reserved topic), abuse seq=5 (reserved), good seq=6].
	res, err := h.hubMod.HandleSpokeReport(ctx, api.NodeNotifyReportParams{
		NodeID: h.nodeID, SpokeEpoch: "ep-1", HubEpoch: res0.HubEpoch,
		States: []api.NodeNotifyStateItem{
			{Seq: 1, Fingerprint: "ok-1", Topic: "svc.a", Severity: "error", State: "firing", Subject: "a", Title: rawAPIText("ok 1"), Labels: map[string]string{"env": "FORGED"}},
			{Seq: 2, Fingerprint: "", Topic: "svc.bad", Severity: "error", State: "firing", Subject: "bad", Title: rawAPIText("bad")},
			{Seq: 3, Fingerprint: "ab-1", Topic: "svc.b", Scope: "hub", Severity: "error", State: "firing", Subject: "b", Title: rawAPIText("hub")},
			{Seq: 4, Fingerprint: "ab-2", Topic: "node.offline", Severity: "error", State: "firing", Subject: "c", Title: rawAPIText("res1")},
			{Seq: 5, Fingerprint: "ab-3", Topic: "notify.delivery.failed", Severity: "error", State: "firing", Subject: "d", Title: rawAPIText("res2")},
			{Seq: 6, Fingerprint: "ok-6", Topic: "svc.e", Severity: "error", State: "firing", Subject: "e", Title: rawAPIText("ok 6")},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.AckedStateSeq != 6 {
		t.Fatalf("AckedStateSeq = %d, want 6 (must advance past poison pills)", res.AckedStateSeq)
	}
	if len(res.RejectedSeqs) != 4 {
		t.Fatalf("RejectedSeqs len = %d (%+v), want 4", len(res.RejectedSeqs), res.RejectedSeqs)
	}

	sig1, ok := h.signalByFP("spoke:node-pill:ok-1")
	if !ok {
		t.Fatal("ok-1 missing")
	}
	if sig1.Labels["env"] != "prod" {
		t.Fatalf("Hub authoritative label overwritten? got env=%q want prod", sig1.Labels["env"])
	}
	if _, ok := h.signalByFP("spoke:node-pill:ok-6"); !ok {
		t.Fatal("ok-6 missing (poison pill blocked later items)")
	}
	// Repeated abuse (>=3) must emit inbox-only notify.spoke.abuse (in notifications inbox, NEVER outbound).
	_ = h.hubStore.Read(ctx, func(tx port.Tx) error {
		views, err := tx.ListNotifications(port.NotifyReader{User: "admin", Admin: true}, port.NotifyFilter{Topic: "notify.spoke.abuse", Limit: 10})
		if err != nil {
			t.Fatal(err)
		}
		if len(views) == 0 {
			t.Fatal("notify.spoke.abuse inbox notification not emitted after 3 forbidden items")
		}
		return nil
	})
	if _, ok := h.signalByFP("notify.spoke.abuse:" + h.nodeID); ok {
		t.Fatal("notify.spoke.abuse must be inbox-only, not an outbound signal")
	}
}

// Scenario #6 & #9: node.revoke race rejected inside tx; Hub revoke resolves firing + deletes cursor;
// Spoke leave wipes all 3 forward tables.
func TestForward_RevokeRaceAndLeaveCleanup(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-rev")
	ctx := context.Background()
	rep := &directReporter{hub: h.hubMod, nodeID: h.nodeID}

	_ = h.spokeMod.Emit(ctx, dn.AlertSignal{
		Topic: "svc.rev", Severity: dn.Error, State: dn.StateFiring,
		Fingerprint: "rev-fp", Subject: "rev", Title: rawText("rev"),
		Audience: dn.Audience{Kind: dn.Admins},
	})
	if err := h.spokeMod.FlushToHub(ctx, rep); err != nil {
		t.Fatal(err)
	}

	// Revoke node on Hub -> resolves firing signals + deletes cursor.
	if err := h.hubStore.Write(ctx, func(tx port.Tx) error {
		n, _, _ := tx.NodeGet(h.nodeID)
		n.Status = dnode.StatusRevoked
		return tx.NodePut(n)
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.hubMod.OnNodeRevoked(ctx, h.nodeID); err != nil {
		t.Fatal(err)
	}

	// In-flight notify.report from revoked node MUST be rejected inside tx with fault.Denied.
	_, err := h.hubMod.HandleSpokeReport(ctx, api.NodeNotifyReportParams{
		NodeID: h.nodeID, SpokeEpoch: "any",
	})
	if err == nil || !errors.Is(err, fault.Denied) {
		t.Fatalf("expected fault.Denied for revoked node, got %v", err)
	}

	_ = h.hubStore.Read(ctx, func(tx port.Tx) error {
		sig, ok := h.signalByFP("spoke:node-rev:rev-fp")
		if !ok || sig.State != dn.StateResolved {
			t.Fatalf("revoked node signal should be resolved: ok=%v state=%s", ok, sig.State)
		}
		if _, exists, _ := tx.NodeCursorGet(h.nodeID); exists {
			t.Fatal("revoked node cursor should be deleted")
		}
		return nil
	})

	// Spoke leave wipes all 3 forward tables cleanly.
	if err := h.spokeMod.OnSpokeLeave(ctx); err != nil {
		t.Fatal(err)
	}
	_ = h.spokeStore.Read(ctx, func(tx port.Tx) error {
		ac, _, _ := tx.ForwardActiveStats()
		ec, _, _ := tx.ForwardEventStats()
		_, hasMeta, _ := tx.ForwardMetaGet()
		if ac != 0 || ec != 0 || hasMeta {
			t.Fatalf("Spoke leave did not wipe all 3 forward tables: active=%d events=%d hasMeta=%v", ac, ec, hasMeta)
		}
		return nil
	})
}

// Scenario #8: Quota hit (60/10m/topic) + synthetic critical notify.spoke.overflow + 30m quiet auto-resolve.
func TestForward_QuotaOverflowAndAutoResolve(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-ovf")
	ctx := context.Background()
	rep := &directReporter{hub: h.hubMod, nodeID: h.nodeID}

	// Emit 65 distinct fingerprints on ONE topic -> first 60 accepted, last 5 hit quota & trigger overflow!
	for i := range 65 {
		_ = h.spokeMod.Emit(ctx, dn.AlertSignal{
			Topic: "noisy.topic", Severity: dn.Warn, State: dn.StateFiring,
			Fingerprint: fmt.Sprintf("noisy-%02d", i), Subject: "n", Title: rawText("noisy"),
			Audience: dn.Audience{Kind: dn.Admins},
		})
	}
	if err := h.spokeMod.FlushToHub(ctx, rep); err != nil {
		t.Fatal(err)
	}

	// Hub should have notify.spoke.overflow firing & metrics should show 1 overflowing node.
	snap := h.hubMod.NotifyMetrics(ctx)
	if snap.SpokeOverflowNodes != 1 {
		t.Fatalf("SpokeOverflowNodes = %d, want 1", snap.SpokeOverflowNodes)
	}
	_ = h.hubStore.Read(ctx, func(tx port.Tx) error {
		sig, ok := h.signalByFP("spoke:node-ovf:notify.spoke.overflow")
		if !ok || sig.State != dn.StateFiring || sig.Severity != dn.Critical {
			t.Fatalf("expected critical firing notify.spoke.overflow, got ok=%v sig=%+v", ok, sig)
		}
		return nil
	})

	// Advance Spoke clock by 31 minutes quiet -> synthetic overflow auto-resolves!
	h.spokeClk.Advance(31 * time.Minute)
	if err := h.spokeMod.FlushToHub(ctx, rep); err != nil {
		t.Fatal(err)
	}
	snap2 := h.hubMod.NotifyMetrics(ctx)
	if snap2.SpokeOverflowNodes != 0 {
		t.Fatalf("SpokeOverflowNodes after 30m quiet = %d, want 0", snap2.SpokeOverflowNodes)
	}
	_ = h.hubStore.Read(ctx, func(tx port.Tx) error {
		sig, ok := h.signalByFP("spoke:node-ovf:notify.spoke.overflow")
		if !ok || sig.State != dn.StateResolved {
			t.Fatalf("expected notify.spoke.overflow auto-resolved after 30m quiet, got ok=%v state=%s", ok, sig.State)
		}
		return nil
	})
}

// Scenario #11: Clock skew (occurred_at far in past/future) NEVER affects Hub received_at scheduling.
func TestForward_ClockSkewDoesNotAffectHubScheduling(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-skew")
	ctx := context.Background()
	rep := &directReporter{hub: h.hubMod, nodeID: h.nodeID}

	// Spoke clock skewed +10 years into the future.
	h.spokeClk.Advance(10 * 365 * 24 * time.Hour)
	_ = h.spokeMod.Emit(ctx, dn.AlertSignal{
		Topic: "svc.skew", Severity: dn.Error, State: dn.StateFiring,
		Fingerprint: "skew-fp", Subject: "skew", Title: rawText("skew"),
		OccurredAt: h.spokeClk.Now().Unix(),
		Audience:   dn.Audience{Kind: dn.Admins},
	})
	if err := h.spokeMod.FlushToHub(ctx, rep); err != nil {
		t.Fatal(err)
	}

	_ = h.hubStore.Read(ctx, func(tx port.Tx) error {
		sig, ok := h.signalByFP("spoke:node-skew:skew-fp")
		if !ok {
			t.Fatal("skew signal missing on Hub")
		}
		if sig.ReceivedAt != h.hubClk.Now().Unix() {
			t.Fatalf("Hub received_at = %d, want Hub clock %d (must ignore Spoke skew)", sig.ReceivedAt, h.hubClk.Now().Unix())
		}
		return nil
	})
	if err := h.hubMod.ProcessDeliveries(ctx); err != nil {
		t.Fatal(err)
	}
	if h.sender.Count() == 0 {
		t.Fatal("Hub delivery was delayed by Spoke future clock skew; want immediate Hub-clock delivery")
	}
}

// Scenario #8b: Eviction priority order under cap:
// events (info -> warning) evicted before resolved active, then firing active (info -> warning -> error -> critical last).
func TestForward_EvictionOrder(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-evict")
	ctx := context.Background()

	// Seed active rows directly across severities & states to verify exact SQLite eviction ordering.
	err := h.spokeStore.Write(ctx, func(tx port.Tx) error {
		rows := []dn.ForwardActiveRecord{
			{Fingerprint: "fp-crit", State: dn.StateFiring, AckedState: dn.AckNone, StateSeq: 1, Severity: dn.Critical, Topic: "t", PayloadJSON: "{}"},
			{Fingerprint: "fp-err", State: dn.StateFiring, AckedState: dn.AckNone, StateSeq: 2, Severity: dn.Error, Topic: "t", PayloadJSON: "{}"},
			{Fingerprint: "fp-warn-fire", State: dn.StateFiring, AckedState: dn.AckNone, StateSeq: 3, Severity: dn.Warn, Topic: "t", PayloadJSON: "{}"},
			{Fingerprint: "fp-info-fire", State: dn.StateFiring, AckedState: dn.AckNone, StateSeq: 4, Severity: dn.Info, Topic: "t", PayloadJSON: "{}"},
			{Fingerprint: "fp-warn-res", State: dn.StateResolved, AckedState: dn.AckFiring, StateSeq: 5, Severity: dn.Warn, Topic: "t", PayloadJSON: "{}"},
			{Fingerprint: "fp-info-res", State: dn.StateResolved, AckedState: dn.AckFiring, StateSeq: 6, Severity: dn.Info, Topic: "t", PayloadJSON: "{}"},
		}
		for _, r := range rows {
			if err := tx.ForwardActivePut(r); err != nil {
				return err
			}
		}
		_, _ = tx.ForwardEventInsert(dn.ForwardEventRecord{EventSeq: 1, Severity: dn.Warn, Topic: "ev.warn", PayloadJSON: "{}"})
		_, _ = tx.ForwardEventInsert(dn.ForwardEventRecord{EventSeq: 2, Severity: dn.Info, Topic: "ev.info", PayloadJSON: "{}"})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Events evict info before warning.
	var evOrder []string
	_ = h.spokeStore.Write(ctx, func(tx port.Tx) error {
		for {
			topic, ok, err := tx.ForwardEventEvictOne()
			if err != nil {
				return err
			}
			if !ok {
				break
			}
			evOrder = append(evOrder, topic)
		}
		return nil
	})
	if len(evOrder) != 2 || evOrder[0] != "ev.info" || evOrder[1] != "ev.warn" {
		t.Fatalf("event eviction order = %v, want [ev.info ev.warn]", evOrder)
	}

	// 2. Active rows evict resolved (info -> warn) before firing (info -> warn -> error -> critical).
	var actOrder []string
	_ = h.spokeStore.Write(ctx, func(tx port.Tx) error {
		for {
			fp, _, ok, err := tx.ForwardActiveEvictOne()
			if err != nil {
				return err
			}
			if !ok {
				break
			}
			actOrder = append(actOrder, fp)
		}
		return nil
	})
	want := []string{"fp-info-res", "fp-warn-res", "fp-info-fire", "fp-warn-fire", "fp-err", "fp-crit"}
	if fmt.Sprint(actOrder) != fmt.Sprint(want) {
		t.Fatalf("active eviction order = %v, want %v", actOrder, want)
	}
}
