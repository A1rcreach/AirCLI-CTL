package e2e_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

type faultReporter struct {
	hub interface {
		HandleSpokeReport(context.Context, api.NodeNotifyReportParams) (api.NodeNotifyReportResult, error)
	}
	nodeID   string
	onCall   func(call int, p api.NodeNotifyReportParams) (fail bool)
	calls    int
	seenReqs []api.NodeNotifyReportParams
}

func (r *faultReporter) NotifyReport(ctx context.Context, p api.NodeNotifyReportParams) (api.NodeNotifyReportResult, error) {
	r.calls++
	p.NodeID = r.nodeID
	r.seenReqs = append(r.seenReqs, p)
	if r.onCall != nil && r.onCall(r.calls, p) {
		return api.NodeNotifyReportResult{}, errors.New("injected network failure")
	}
	return r.hub.HandleSpokeReport(ctx, p)
}

// P1-1 & P1-5: Snapshot interruption on page 2 recovers cleanly without losing alerts,
// and LagEstimate counts only unacked rows (0 once flushed).
func TestNotifySpokeSnapshotInterruptionRecoveryAndLagEstimate(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-snap-fail")
	ctx := context.Background()

	// Buffer 120 distinct firing fingerprints on Spoke (> MaxReportBatchItems=100 -> 2 snapshot pages).
	for i := range 120 {
		fp := fmt.Sprintf("fp-%03d", i)
		if err := h.spokeMod.BufferForSpoke(ctx, dn.AlertSignal{
			Origin: dn.OriginLocal, NodeID: h.nodeID, Topic: fmt.Sprintf("svc.%d", i/30),
			Severity: dn.Error, State: dn.StateFiring, Fingerprint: fp,
			Subject: fp, Title: rawText(fp), Audience: dn.Audience{Kind: dn.Admins},
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Inject failure on the 2nd snapshot page (call #1 = incremental -> SnapshotRequired, call #2 = snap page 1, call #3 = snap page 2 FAIL).
	failedOnce := false
	rep := &faultReporter{
		hub:    h.hubMod,
		nodeID: h.nodeID,
		onCall: func(_ int, p api.NodeNotifyReportParams) bool {
			if p.IsSnapshot && p.SnapshotDone && !failedOnce {
				failedOnce = true
				return true
			}
			return false
		},
	}

	if err := h.spokeMod.FlushToHub(ctx, rep); err == nil {
		t.Fatal("expected first FlushToHub to fail on snapshot page 2")
	}
	// Hub must still have SnapshotInProgress=true and Spoke must NOT have persisted HubEpoch.
	_ = h.hubStore.Read(ctx, func(tx port.Tx) error {
		cur, ok, err := tx.NodeCursorGet(h.nodeID)
		if err != nil || !ok || !cur.SnapshotInProgress {
			t.Fatalf("expected Hub SnapshotInProgress=true, got ok=%v cur=%+v", ok, cur)
		}
		return nil
	})

	// Retry FlushToHub: Hub rejects incremental with SnapshotRequired, Spoke completes full 2-page snapshot!
	if err := h.spokeMod.FlushToHub(ctx, rep); err != nil {
		t.Fatalf("second FlushToHub failed: %v", err)
	}
	var activeOnHub int64
	_ = h.hubStore.Read(ctx, func(tx port.Tx) error {
		var err error
		activeOnHub, _, err = tx.CountActiveSignals(h.nodeID)
		return err
	})
	if activeOnHub != 120 {
		t.Fatalf("expected all 120 signals recovered on Hub after snapshot retry, got %d", activeOnHub)
	}

	// P1-5: Emit 1 new signal and flush; LagEstimate must be 0 (not 120!).
	_ = h.spokeMod.BufferForSpoke(ctx, dn.AlertSignal{
		Origin: dn.OriginLocal, NodeID: h.nodeID, Topic: "svc.down",
		Severity: dn.Error, State: dn.StateFiring, Fingerprint: "fp-after",
		Subject: "after", Title: rawText("after"), Audience: dn.Audience{Kind: dn.Admins},
	})
	rep.seenReqs = nil
	if err := h.spokeMod.FlushToHub(ctx, rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.seenReqs) == 0 || rep.seenReqs[len(rep.seenReqs)-1].LagEstimate != 0 {
		t.Fatalf("expected LagEstimate == 0 after single-item batch, got %+v", rep.seenReqs)
	}
}

// P1-2: Synthetic notify.spoke.overflow auto-resolve survives RPC failure and retries until Hub ACKs.
func TestNotifyOverflowAutoResolveRetrySafe(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-ovf-retry")
	ctx := context.Background()

	// Exceed per-topic quota (60/10m) to trigger synthetic notify.spoke.overflow.
	for i := range 65 {
		_ = h.spokeMod.BufferForSpoke(ctx, dn.AlertSignal{
			Origin: dn.OriginLocal, NodeID: h.nodeID, Topic: "noisy.topic",
			Severity: dn.Warn, State: dn.StateFiring,
			Subject: fmt.Sprintf("e-%d", i), Title: rawText("noisy"), Audience: dn.Audience{Kind: dn.Admins},
		})
	}
	rep := &faultReporter{hub: h.hubMod, nodeID: h.nodeID}
	if err := h.spokeMod.FlushToHub(ctx, rep); err != nil {
		t.Fatal(err)
	}

	// Advance 31 minutes so 30m quiet period elapses -> synthetic resolve generated.
	h.spokeClk.Advance(31 * time.Minute)
	h.hubClk.Advance(31 * time.Minute)

	// Fail the first RPC carrying the overflow resolve!
	failResolve := true
	rep.onCall = func(_ int, p api.NodeNotifyReportParams) bool {
		if p.Overflow != nil && !p.Overflow.Active && failResolve {
			failResolve = false
			return true
		}
		return false
	}
	if err := h.spokeMod.FlushToHub(ctx, rep); err == nil {
		t.Fatal("expected injected RPC failure on resolve")
	}
	// OverflowSeq must still exceed AckedOverflowSeq on Spoke so retry re-sends!
	_ = h.spokeStore.Read(ctx, func(tx port.Tx) error {
		meta, ok, err := tx.ForwardMetaGet()
		if err != nil || !ok || meta.OverflowActive || meta.OverflowSeq <= meta.AckedOverflowSeq {
			t.Fatalf("expected unacked inactive overflow after failed resolve RPC, got %+v", meta)
		}
		return nil
	})

	// Second FlushToHub succeeds and ACKs -> Hub marks OverflowActive=false and Spoke AckedOverflowSeq catches up!
	if err := h.spokeMod.FlushToHub(ctx, rep); err != nil {
		t.Fatalf("retry FlushToHub failed: %v", err)
	}
	_ = h.spokeStore.Read(ctx, func(tx port.Tx) error {
		meta, _, _ := tx.ForwardMetaGet()
		if meta.OverflowActive || meta.AckedOverflowSeq != meta.OverflowSeq {
			t.Fatalf("expected Spoke OverflowActive=false & AckedOverflowSeq==OverflowSeq after ACK, got %+v", meta)
		}
		return nil
	})
	_ = h.hubStore.Read(ctx, func(tx port.Tx) error {
		cur, _, _ := tx.NodeCursorGet(h.nodeID)
		if cur.OverflowActive {
			t.Fatalf("expected Hub cursor OverflowActive=false after resolve ACK")
		}
		return nil
	})
}

// P1-7: Spoke mode Emit buffers to forward outbox and skips local routing/deliveries.
func TestNotifySpokeModeSkipsLocalRoutingAndDeliveries(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-spoke-skip")
	ctx := context.Background()

	// Configure a local channel + route on the Spoke DB and enable IsSpokeMode.
	chRes, err := callNotify(t, h.spokeMod, api.OpNotifyChannelCreate, &api.NotifyChannelCreateParams{
		Name: "local-ch", Kind: "webhook", Config: json.RawMessage(`{"url":"https://hooks.example.com/local"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := callNotify(t, h.spokeMod, api.OpNotifyRouteCreate, &api.NotifyRouteCreateParams{
		Name: "local-rt", Priority: 1, ChannelIDs: []string{chRes.(api.NotifyChannelInfo).ID},
	}); err != nil {
		t.Fatal(err)
	}
	h.spokeMod.IsSpokeMode = func(context.Context) bool { return true }

	if err := h.spokeMod.Emit(ctx, dn.AlertSignal{
		Origin: dn.OriginLocal, NodeID: h.nodeID, Topic: "svc.down",
		Severity: dn.Error, State: dn.StateFiring, Fingerprint: "fp-spoke-only",
		Subject: "web", Title: rawText("web down"), Audience: dn.Audience{Kind: dn.Admins},
	}); err != nil {
		t.Fatal(err)
	}

	var ps dn.PipelineStats
	var fwdCount int
	if err := h.spokeStore.Read(ctx, func(tx port.Tx) error {
		var err error
		ps, err = tx.PipelineStatus()
		if err != nil {
			return err
		}
		fwdCount, _, err = tx.ForwardActiveStats()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var delTotal int64
	for _, v := range ps.QueueByState {
		delTotal += v
	}
	if delTotal != 0 {
		t.Fatalf("Spoke mode must not enqueue local deliveries, got %+v", ps.QueueByState)
	}
	if fwdCount != 1 {
		t.Fatalf("expected 1 buffered forward active signal on Spoke, got %d", fwdCount)
	}
}

func (h *forwardHarness) spokeMeta(t *testing.T) dn.ForwardMeta {
	t.Helper()
	var meta dn.ForwardMeta
	if err := h.spokeStore.Read(context.Background(), func(tx port.Tx) error {
		var err error
		meta, _, err = tx.ForwardMetaGet()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return meta
}

func (h *forwardHarness) hubCursor(t *testing.T) dn.NodeCursorRecord {
	t.Helper()
	var cur dn.NodeCursorRecord
	if err := h.hubStore.Read(context.Background(), func(tx port.Tx) error {
		var err error
		cur, _, err = tx.NodeCursorGet(h.nodeID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return cur
}

// restartHubEpoch simulates a Hub restart/restore that rotates notify_hub_epoch,
// forcing the next Spoke report into a keyset snapshot.
var restartEpochSeq atomic.Int64

func (h *forwardHarness) restartHubEpoch(t *testing.T) {
	t.Helper()
	ep := fmt.Sprintf("hub-epoch-after-restart-%d", restartEpochSeq.Add(1))
	if err := h.hubStore.Write(context.Background(), func(tx port.Tx) error {
		return tx.MetaSet("notify_hub_epoch", ep)
	}); err != nil {
		t.Fatal(err)
	}
}

func overflowQuotaBurst(t *testing.T, h *forwardHarness, topic, prefix string, n int) {
	t.Helper()
	for i := range n {
		if err := h.spokeMod.BufferForSpoke(context.Background(), dn.AlertSignal{
			Origin: dn.OriginLocal, NodeID: h.nodeID, Topic: topic,
			Severity: dn.Warn, State: dn.StateFiring, Fingerprint: fmt.Sprintf("%s-%d", prefix, i),
			Subject: fmt.Sprintf("%s-%d", prefix, i), Title: rawText("noisy"), Audience: dn.Audience{Kind: dn.Admins},
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func countSnapshots(reqs []api.NodeNotifyReportParams) int {
	n := 0
	for _, p := range reqs {
		if p.IsSnapshot {
			n++
		}
	}
	return n
}

// P1: overflow firing acked -> 30m quiet allocates OverflowResolveSeq=R, resolve send fails ->
// new firing rows with seq > R -> Hub restart forces snapshot -> snapshot must carry the
// synthetic resolve so the Hub overflow alert resolves and Spoke OverflowActive returns to false.
func TestNotifyOrthogonalOverflowConvergesAcrossHubRestartAndSnapshot(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-snap-ovf-resolve")
	ctx := context.Background()

	overflowQuotaBurst(t, h, "noisy.topic", "a", 65)
	rep := &faultReporter{hub: h.hubMod, nodeID: h.nodeID}
	if err := h.spokeMod.FlushToHub(ctx, rep); err != nil {
		t.Fatal(err)
	}
	if sig, ok := h.signalByFP("spoke:" + h.nodeID + ":notify.spoke.overflow"); !ok || sig.State != dn.StateFiring {
		t.Fatalf("expected overflow firing on Hub, ok=%v sig=%+v", ok, sig)
	}
	if m := h.spokeMeta(t); !m.OverflowActive || m.OverflowSeq != m.AckedOverflowSeq {
		t.Fatalf("expected overflow firing acked on Spoke, got %+v", m)
	}

	// Repeat overflow drops while still active: OverflowSeq advances & Hub updates dropped count.
	overflowQuotaBurst(t, h, "noisy.topic", "a2", 3)
	if err := h.spokeMod.FlushToHub(ctx, rep); err != nil {
		t.Fatal(err)
	}
	if m := h.spokeMeta(t); m.OverflowDropped < 8 || m.AckedOverflowSeq != m.OverflowSeq {
		t.Fatalf("expected stacked overflow drops acked, got %+v", m)
	}

	// 31m quiet -> OverflowActive flips false & OverflowSeq advances; its RPC fails.
	h.spokeClk.Advance(31 * time.Minute)
	h.hubClk.Advance(31 * time.Minute)
	rep.onCall = func(_ int, p api.NodeNotifyReportParams) bool {
		return p.Overflow != nil && !p.Overflow.Active
	}
	if err := h.spokeMod.FlushToHub(ctx, rep); err == nil {
		t.Fatal("expected injected failure on overflow resolve")
	}
	rep.onCall = nil
	m := h.spokeMeta(t)
	if m.OverflowActive || m.OverflowSeq <= m.AckedOverflowSeq {
		t.Fatalf("expected pending inactive overflow transition, got %+v", m)
	}
	resolveSeq := m.OverflowSeq

	// New firings on a fresh topic advance state_seq independently of overflow_seq.
	for i := range 3 {
		fp := fmt.Sprintf("later-%d", i)
		if err := h.spokeMod.BufferForSpoke(ctx, dn.AlertSignal{
			Origin: dn.OriginLocal, NodeID: h.nodeID, Topic: "svc.later",
			Severity: dn.Error, State: dn.StateFiring, Fingerprint: fp,
			Subject: fp, Title: rawText(fp), Audience: dn.Audience{Kind: dn.Admins},
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Hub restart -> snapshot fails once, then retries and converges in one FlushToHub!
	h.restartHubEpoch(t)
	failedSnap := false
	rep.onCall = func(_ int, p api.NodeNotifyReportParams) bool {
		if p.IsSnapshot && p.SnapshotDone && !failedSnap {
			failedSnap = true
			return true
		}
		return false
	}
	if err := h.spokeMod.FlushToHub(ctx, rep); err == nil {
		t.Fatal("expected injected snapshot failure")
	}
	rep.onCall = nil
	rep.seenReqs = nil
	if err := h.spokeMod.FlushToHub(ctx, rep); err != nil {
		t.Fatal(err)
	}
	if countSnapshots(rep.seenReqs) == 0 {
		t.Fatalf("expected snapshot after Hub restart, reqs=%+v", rep.seenReqs)
	}
	// Snapshot pages must be pure notify_forward_active rows (never carry overflow in States).
	sentResolve := false
	for _, p := range rep.seenReqs {
		for _, st := range p.States {
			if st.Topic == "notify.spoke.overflow" {
				t.Fatalf("notify.spoke.overflow must never appear in p.States: %+v", st)
			}
		}
		if !p.IsSnapshot && p.Overflow != nil && !p.Overflow.Active && p.Overflow.Seq == resolveSeq {
			sentResolve = true
		}
	}
	if !sentResolve {
		t.Fatalf("expected orthogonal Overflow resolve seq=%d after snapshot, reqs=%+v", resolveSeq, rep.seenReqs)
	}
	if sig, ok := h.signalByFP("spoke:" + h.nodeID + ":notify.spoke.overflow"); !ok || sig.State != dn.StateResolved {
		t.Fatalf("Hub overflow alert must be resolved after snapshot, ok=%v state=%s", ok, sig.State)
	}
	if cur := h.hubCursor(t); cur.OverflowActive || cur.SnapshotInProgress || cur.LastOverflowSeq != resolveSeq {
		t.Fatalf("expected Hub cursor OverflowActive=false & LastOverflowSeq=%d, got %+v", resolveSeq, cur)
	}
	if m := h.spokeMeta(t); m.OverflowActive || m.AckedOverflowSeq != resolveSeq {
		t.Fatalf("expected Spoke OverflowActive=false & AckedOverflowSeq=%d, got %+v", resolveSeq, m)
	}
	for i := range 3 {
		if sig, ok := h.signalByFP(fmt.Sprintf("spoke:%s:later-%d", h.nodeID, i)); !ok || sig.State != dn.StateFiring {
			t.Fatalf("later firing %d missing on Hub: ok=%v", i, ok)
		}
	}
}

// Orthogonal overflow: unacked firing converges on first contact, already-acked firing
// is not re-sent on Hub restart, and mid-snapshot overflow trigger/resolve converge cleanly.
func TestNotifyOrthogonalOverflowFirstContactAndMidSnapshot(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-snap-ovf-fire")
	ctx := context.Background()

	overflowQuotaBurst(t, h, "noisy.topic", "b", 65)
	m := h.spokeMeta(t)
	if !m.OverflowActive || m.OverflowSeq <= m.AckedOverflowSeq {
		t.Fatalf("expected unacked overflow firing, got %+v", m)
	}
	fireSeq := m.OverflowSeq

	// First contact triggers snapshot, then immediately sends orthogonal Overflow.
	rep := &faultReporter{hub: h.hubMod, nodeID: h.nodeID}
	if err := h.spokeMod.FlushToHub(ctx, rep); err != nil {
		t.Fatal(err)
	}
	if countSnapshots(rep.seenReqs) == 0 {
		t.Fatalf("expected snapshot on first contact, reqs=%+v", rep.seenReqs)
	}
	sentFire := false
	for _, p := range rep.seenReqs {
		for _, st := range p.States {
			if st.Topic == "notify.spoke.overflow" {
				t.Fatalf("notify.spoke.overflow must never appear in p.States: %+v", st)
			}
		}
		if !p.IsSnapshot && p.Overflow != nil && p.Overflow.Active && p.Overflow.Seq == fireSeq {
			sentFire = true
		}
	}
	if !sentFire {
		t.Fatalf("expected orthogonal Overflow firing seq=%d after snapshot, reqs=%+v", fireSeq, rep.seenReqs)
	}
	if sig, ok := h.signalByFP("spoke:" + h.nodeID + ":notify.spoke.overflow"); !ok || sig.State != dn.StateFiring {
		t.Fatalf("Hub must hold overflow firing after snapshot, ok=%v sig=%+v", ok, sig)
	}
	if cur := h.hubCursor(t); !cur.OverflowActive || cur.LastOverflowSeq != fireSeq {
		t.Fatalf("expected Hub cursor OverflowActive=true & LastOverflowSeq=%d, got %+v", fireSeq, cur)
	}

	// Hub restart while overflow firing is already acked: must NOT re-send Overflow.
	h.restartHubEpoch(t)
	_ = h.spokeMod.BufferForSpoke(ctx, dn.AlertSignal{
		Origin: dn.OriginLocal, NodeID: h.nodeID, Topic: "svc.ping",
		Severity: dn.Info, State: dn.StateFiring, Fingerprint: "ping-1",
		Subject: "ping", Title: rawText("ping"), Audience: dn.Audience{Kind: dn.Admins},
	})
	rep.seenReqs = nil
	if err := h.spokeMod.FlushToHub(ctx, rep); err != nil {
		t.Fatal(err)
	}
	for _, p := range rep.seenReqs {
		if p.Overflow != nil {
			t.Fatalf("already-acked overflow must not be re-sent on Hub restart: %+v", p.Overflow)
		}
	}

	// Mid-snapshot quiet elapse: advance clock during snapshot callback -> resolves cleanly.
	h.restartHubEpoch(t)
	_ = h.spokeMod.BufferForSpoke(ctx, dn.AlertSignal{
		Origin: dn.OriginLocal, NodeID: h.nodeID, Topic: "svc.ping2",
		Severity: dn.Info, State: dn.StateFiring, Fingerprint: "ping-2",
		Subject: "ping2", Title: rawText("ping2"), Audience: dn.Audience{Kind: dn.Admins},
	})
	advanced := false
	rep.onCall = func(_ int, p api.NodeNotifyReportParams) bool {
		if p.IsSnapshot && !advanced {
			advanced = true
			h.spokeClk.Advance(31 * time.Minute)
			h.hubClk.Advance(31 * time.Minute)
		}
		return false
	}
	if err := h.spokeMod.FlushToHub(ctx, rep); err != nil {
		t.Fatal(err)
	}
	rep.onCall = nil
	if !advanced {
		t.Fatal("expected mid-snapshot callback to run")
	}
	if sig, ok := h.signalByFP("spoke:" + h.nodeID + ":notify.spoke.overflow"); !ok || sig.State != dn.StateResolved {
		t.Fatalf("expected overflow resolved after mid-snapshot quiet, ok=%v state=%s", ok, sig.State)
	}
	if cur := h.hubCursor(t); cur.OverflowActive {
		t.Fatalf("expected Hub cursor OverflowActive=false, got %+v", cur)
	}
}

// Forging notify.spoke.overflow inside p.States or p.Events must be rejected as a
// reserved topic and counted toward Spoke abuse (zero backdoor compatibility).
func TestNotifyHubRejectsForgedOverflowInStatesAsAbuse(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-forged-ovf")
	ctx := context.Background()

	rep := &faultReporter{hub: h.hubMod, nodeID: h.nodeID}
	_ = h.spokeMod.BufferForSpoke(ctx, dn.AlertSignal{
		Origin: dn.OriginLocal, NodeID: h.nodeID, Topic: "svc.init",
		Severity: dn.Info, State: dn.StateFiring, Fingerprint: "init",
		Subject: "init", Title: rawText("init"), Audience: dn.Audience{Kind: dn.Admins},
	})
	if err := h.spokeMod.FlushToHub(ctx, rep); err != nil {
		t.Fatal(err)
	}
	meta := h.spokeMeta(t)

	res, err := h.hubMod.HandleSpokeReport(ctx, api.NodeNotifyReportParams{
		NodeID:     h.nodeID,
		SpokeEpoch: meta.SpokeEpoch,
		HubEpoch:   meta.HubEpoch,
		States: []api.NodeNotifyStateItem{
			{Seq: meta.AckedStateSeq + 1, Fingerprint: "notify.spoke.overflow", Topic: "notify.spoke.overflow", Severity: string(dn.Critical), State: string(dn.StateFiring), Subject: "fake", Title: rawAPIText("fake"), OccurredAt: h.hubClk.Now().Unix()},
			{Seq: meta.AckedStateSeq + 2, Fingerprint: "notify.spoke.overflow", Topic: "notify.spoke.overflow", Severity: string(dn.Critical), State: string(dn.StateResolved), Subject: "fake", Title: rawAPIText("fake"), OccurredAt: h.hubClk.Now().Unix()},
		},
		Events: []api.NodeNotifyEventItem{
			{Seq: meta.AckedEventSeq + 1, Topic: "notify.spoke.overflow", Severity: string(dn.Critical), Subject: "fake", Title: rawAPIText("fake"), OccurredAt: h.hubClk.Now().Unix()},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.RejectedSeqs) != 3 {
		t.Fatalf("expected all 3 forged overflow items rejected, got %+v", res.RejectedSeqs)
	}
	for _, rej := range res.RejectedSeqs {
		if rej.Reason != "forbidden scope or reserved topic" {
			t.Fatalf("expected reserved topic rejection, got %+v", rej)
		}
	}
	if _, ok := h.signalByFP("spoke:" + h.nodeID + ":notify.spoke.overflow"); ok {
		t.Fatal("forged notify.spoke.overflow in p.States must NOT create a signal on Hub")
	}
	if cur := h.hubCursor(t); cur.OverflowActive || cur.LastOverflowSeq != 0 {
		t.Fatalf("forged overflow in p.States must NOT mutate overflow cursor, got %+v", cur)
	}
	// 3 forged overflow items must emit inbox-only notify.spoke.abuse (never outbound signal).
	_ = h.hubStore.Read(ctx, func(tx port.Tx) error {
		views, err := tx.ListNotifications(port.NotifyReader{User: "admin", Admin: true}, port.NotifyFilter{Topic: "notify.spoke.abuse", Limit: 10})
		if err != nil {
			t.Fatal(err)
		}
		if len(views) == 0 {
			t.Fatal("expected notify.spoke.abuse inbox notification after 3 forged overflow items")
		}
		return nil
	})
	if _, ok := h.signalByFP("notify.spoke.abuse:" + h.nodeID); ok {
		t.Fatal("notify.spoke.abuse must be inbox-only, not an outbound signal")
	}
}
