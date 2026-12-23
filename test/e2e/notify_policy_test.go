package e2e_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/matcher"
)

func callNotify(t *testing.T, mod interface{ Ops() []module.OpDef }, op api.Op, params any) (any, error) {
	t.Helper()
	for _, def := range mod.Ops() {
		if def.Op == op {
			return def.Handler(&module.Call{
				Ctx:    context.Background(),
				Caller: module.Caller{User: "admin"},
				Params: params,
			})
		}
	}
	t.Fatalf("op %s not registered", op)
	return nil, nil
}

func TestPolicy_TOCTOUSilenceDuringGroupWait(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-sil")
	ctx := context.Background()
	h.hubMod.GroupWait = 60 * time.Second

	_ = h.hubMod.Emit(ctx, dn.AlertSignal{
		Origin: dn.OriginLocal, NodeID: "node-sil", Topic: "disk.warn",
		Severity: dn.Warn, State: dn.StateFiring, Fingerprint: "fp-sil",
		Subject: "sda", Title: rawText("disk"), Audience: dn.Audience{Kind: dn.Admins},
	})

	now := h.hubClk.Now().Unix()
	if err := h.hubStore.Write(ctx, func(tx port.Tx) error {
		return tx.CreateSilence(dn.Silence{
			ID: "sil-mid", Matchers: []matcher.Spec{{Name: "topic", Op: matcher.OpEqual, Value: "disk.warn"}},
			StartsAt: now, EndsAt: now + 3600, CreatedAt: now, UpdatedAt: now,
		})
	}); err != nil {
		t.Fatal(err)
	}

	h.hubClk.Advance(65 * time.Second)
	if err := h.hubMod.ProcessDeliveries(ctx); err != nil {
		t.Fatal(err)
	}
	if h.sender.Count() != 0 {
		t.Fatalf("TOCTOU failure: silenced delivery sent %d times, want 0", h.sender.Count())
	}
}

func TestPolicy_TOCTOUInhibitAtFlushAndNoRetroactiveBlast(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-inh")
	ctx := context.Background()
	h.hubMod.GroupWait = 60 * time.Second

	now := h.hubClk.Now().Unix()
	if err := h.hubStore.Write(ctx, func(tx port.Tx) error {
		return tx.CreateInhibitRule(dn.InhibitRule{
			ID: "inh-1", Name: "offline-inhibits-cpu", Enabled: true,
			SourceMatchers: []matcher.Spec{{Name: "topic", Op: matcher.OpEqual, Value: "node.offline"}},
			TargetMatchers: []matcher.Spec{{Name: "topic", Op: matcher.OpRegex, Value: "node\\.threshold\\..*"}},
			EqualLabels:    []string{"node_id"},
			CreatedAt:      now, UpdatedAt: now,
		})
	}); err != nil {
		t.Fatal(err)
	}

	_ = h.hubMod.Emit(ctx, dn.AlertSignal{
		Origin: dn.OriginLocal, NodeID: "node-inh", Topic: "node.threshold.cpu",
		Severity: dn.Error, State: dn.StateFiring, Fingerprint: "fp-cpu",
		Subject: "cpu", Title: rawText("cpu"), Audience: dn.Audience{Kind: dn.Admins},
	})
	h.hubClk.Advance(10 * time.Second)
	_ = h.hubMod.Emit(ctx, dn.AlertSignal{
		Origin: dn.OriginLocal, NodeID: "node-inh", Topic: "node.offline",
		Severity: dn.Critical, State: dn.StateFiring, Fingerprint: "fp-offline",
		Subject: "node-inh", Title: rawText("offline"), Audience: dn.Audience{Kind: dn.Admins},
	})

	h.hubClk.Advance(65 * time.Second)
	if err := h.hubMod.ProcessDeliveries(ctx); err != nil {
		t.Fatal(err)
	}
	if h.sender.Count() != 1 {
		t.Fatalf("expected only node.offline to deliver (1), got %d deliveries", h.sender.Count())
	}

	_ = h.hubMod.Emit(ctx, dn.ResolveSignal("fp-offline"))
	if err := h.hubMod.ProcessDeliveries(ctx); err != nil {
		t.Fatal(err)
	}
	if h.sender.Count() != 1 {
		t.Fatalf("resolving node.offline retroactively blasted old inhibited alert: got %d deliveries", h.sender.Count())
	}
}

func TestPolicy_OneTierEscalationAndCancellation(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-esc")
	ctx := context.Background()
	now := h.hubClk.Now().Unix()

	if err := h.hubStore.Write(ctx, func(tx port.Tx) error {
		if err := tx.CreateChannel(dn.Channel{
			ID: "ch-esc", Name: "oncall-secondary", Kind: dn.ChannelWebhook, Enabled: true,
			Config: dn.WebhookConfig{URL: "https://hooks.example.test/esc"}, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return err
		}
		return tx.UpdateRoute(dn.Route{
			ID: "rt-default", Name: "default", Priority: 100, Enabled: true,
			ChannelIDs: []string{"ch-1"}, EscalateAfterSec: 300, EscalateChannelIDs: []string{"ch-esc"},
			CreatedAt: now, UpdatedAt: now,
		})
	}); err != nil {
		t.Fatal(err)
	}

	_ = h.hubMod.Emit(ctx, dn.AlertSignal{
		Origin: dn.OriginLocal, NodeID: "node-esc", Topic: "svc.down",
		Severity: dn.Critical, State: dn.StateFiring, Fingerprint: "fp-esc-1",
		Subject: "api", Title: rawText("api"), Audience: dn.Audience{Kind: dn.Admins},
	})
	if err := h.hubMod.ProcessDeliveries(ctx); err != nil {
		t.Fatal(err)
	}
	if h.sender.Count() != 1 {
		t.Fatalf("initial delivery count = %d, want 1", h.sender.Count())
	}
	h.hubClk.Advance(305 * time.Second)
	if err := h.hubMod.ProcessDeliveries(ctx); err != nil {
		t.Fatal(err)
	}
	if h.sender.Count() != 2 {
		t.Fatalf("expected 1 escalation delivery (total 2), got %d", h.sender.Count())
	}
	h.hubClk.Advance(600 * time.Second)
	if err := h.hubMod.ProcessDeliveries(ctx); err != nil {
		t.Fatal(err)
	}
	if h.sender.Count() != 2 {
		t.Fatalf("escalation fired more than once! got %d", h.sender.Count())
	}

	h.sender.Reset()
	_ = h.hubMod.Emit(ctx, dn.AlertSignal{
		Origin: dn.OriginLocal, NodeID: "node-esc", Topic: "svc.down",
		Severity: dn.Critical, State: dn.StateFiring, Fingerprint: "fp-esc-2",
		Subject: "db", Title: rawText("db"), Audience: dn.Audience{Kind: dn.Admins},
	})
	if err := h.hubMod.ProcessDeliveries(ctx); err != nil {
		t.Fatal(err)
	}
	h.hubClk.Advance(100 * time.Second)
	_ = h.hubMod.Emit(ctx, dn.ResolveSignal("fp-esc-2"))
	h.hubClk.Advance(300 * time.Second)
	if err := h.hubMod.ProcessDeliveries(ctx); err != nil {
		t.Fatal(err)
	}
	if h.sender.Count() != 1 {
		t.Fatalf("resolved alert still escalated! got %d sends, want 1", h.sender.Count())
	}
}

func TestDLQ_GovernanceCapsGuardsAndReplay(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-dlq")
	ctx := context.Background()
	now := h.hubClk.Now().Unix()

	tooMany := make([]string, 101)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("d-%d", i)
	}
	if _, err := callNotify(t, h.hubMod, api.OpNotifyDeliveryReplay, &api.NotifyDeliveryBatchParams{IDs: tooMany}); !errors.Is(err, fault.Invalid) {
		t.Fatalf("expected fault.Invalid for replay > 100, got %v", err)
	}
	if _, err := callNotify(t, h.hubMod, api.OpNotifyDeliveryDiscard, &api.NotifyDeliveryBatchParams{IDs: tooMany}); !errors.Is(err, fault.Invalid) {
		t.Fatalf("expected fault.Invalid for discard > 100, got %v", err)
	}

	if err := h.hubStore.Write(ctx, func(tx port.Tx) error {
		_ = tx.CreateChannel(dn.Channel{
			ID: "ch-off", Name: "disabled-ch", Kind: dn.ChannelWebhook, Enabled: false,
			Config: dn.WebhookConfig{URL: "https://hooks.example.test/off"}, CreatedAt: now, UpdatedAt: now,
		})
		_, _, err := tx.UpsertSignal(dn.SignalRecord{
			ID: "sig-dlq", Origin: dn.OriginLocal, Topic: "svc.err", Severity: dn.Error,
			State: dn.StateFiring, Fingerprint: "fp-dlq", Title: rawText("err"),
			OccurredAt: now, ReceivedAt: now,
		})
		if err != nil {
			return err
		}
		for _, d := range []dn.DeliveryRecord{
			{ID: "del-dead-ok", ChannelID: "ch-1", SignalID: "sig-dlq", GroupKey: "fp-dlq", State: dn.DeliveryDead, Attempt: 5, LastError: "500", CreatedAt: now, UpdatedAt: now},
			{ID: "del-dead-off", ChannelID: "ch-off", SignalID: "sig-dlq", GroupKey: "fp-dlq", State: dn.DeliveryDead, Attempt: 5, LastError: "500", CreatedAt: now, UpdatedAt: now},
			{ID: "del-sent", ChannelID: "ch-1", SignalID: "sig-dlq", GroupKey: "fp-dlq", State: dn.DeliverySent, Attempt: 1, CreatedAt: now, UpdatedAt: now},
			{ID: "del-discard", ChannelID: "ch-1", SignalID: "sig-dlq", GroupKey: "fp-dlq", State: dn.DeliveryDead, Attempt: 5, CreatedAt: now, UpdatedAt: now},
		} {
			if err := tx.EnqueueDelivery(d); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	outAny, err := callNotify(t, h.hubMod, api.OpNotifyDeliveryReplay, &api.NotifyDeliveryBatchParams{
		IDs: []string{"del-dead-ok", "del-dead-off", "del-sent"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res := outAny.(api.NotifyDeliveryBatchResult)
	if len(res.Outcomes) != 3 || res.Outcomes[0].Status != "replayed" || res.Outcomes[1].Status != "skipped" || res.Outcomes[2].Status != "skipped" {
		t.Fatalf("unexpected replay outcomes: %+v", res.Outcomes)
	}
	if err := h.hubMod.ProcessDeliveries(ctx); err != nil {
		t.Fatal(err)
	}
	if h.sender.Count() != 1 {
		t.Fatalf("expected replayed delivery to send immediately (1), got %d", h.sender.Count())
	}

	discAny, err := callNotify(t, h.hubMod, api.OpNotifyDeliveryDiscard, &api.NotifyDeliveryBatchParams{
		IDs: []string{"del-discard"}, Reason: "stale alert",
	})
	if err != nil {
		t.Fatal(err)
	}
	disc := discAny.(api.NotifyDeliveryBatchResult)
	if len(disc.Outcomes) != 1 || disc.Outcomes[0].Status != "discarded" {
		t.Fatalf("unexpected discard outcomes: %+v", disc.Outcomes)
	}
}

func TestForward_RealSpokeLagEstimate(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-lag")
	ctx := context.Background()

	rep := &directReporter{hub: h.hubMod, nodeID: h.nodeID}
	_ = h.spokeMod.Emit(ctx, dn.AlertSignal{
		Topic: "init.topic", Severity: dn.Info, State: dn.StateFiring,
		Fingerprint: "init-fp", Subject: "init", Title: rawText("init"),
		Audience: dn.Audience{Kind: dn.Admins},
	})
	if err := h.spokeMod.FlushToHub(ctx, rep); err != nil {
		t.Fatal(err)
	}

	for i := range 150 {
		_ = h.spokeMod.Emit(ctx, dn.AlertSignal{
			Topic: fmt.Sprintf("lag.topic.%d", i%3), Severity: dn.Warn, State: dn.StateFiring,
			Fingerprint: fmt.Sprintf("lag-%03d", i), Subject: "lag", Title: rawText("lag"),
			Audience: dn.Audience{Kind: dn.Admins},
		})
	}
	var maxObservedLag int64
	rep.onCall = func(p *api.NodeNotifyReportParams) {
		if p.LagEstimate > maxObservedLag {
			maxObservedLag = p.LagEstimate
		}
	}
	if err := h.spokeMod.FlushToHub(ctx, rep); err != nil {
		t.Fatal(err)
	}
	if maxObservedLag < 50 {
		t.Fatalf("expected Spoke lag_estimate >= 50 on first batch of 150 pending items, got %d", maxObservedLag)
	}
}

func TestPolicy_RoutePreviewEmptySlicesMarshalAsJSONArray(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-preview")

	if _, err := callNotify(t, h.hubMod, api.OpNotifyRouteDelete, &api.NotifyRouteIDParams{ID: "rt-default"}); err != nil {
		t.Fatal(err)
	}

	outAny, err := callNotify(t, h.hubMod, api.OpNotifyRoutePreview, &api.NotifyRoutePreviewParams{
		Labels:      map[string]string{"topic": "unmatched.topic"},
		Fingerprint: "fp-unmatched",
	})
	if err != nil {
		t.Fatal(err)
	}
	res := outAny.(api.NotifyRoutePreviewResult)
	if res.MatchedRouteIDs == nil || res.ChannelIDs == nil || res.EscalateChannelIDs == nil {
		t.Fatalf("expected non-nil empty slices, got %#v", res)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	if !strings.Contains(body, `"matched_route_ids":[]`) || !strings.Contains(body, `"channel_ids":[]`) {
		t.Fatalf("expected [] not null in JSON preview result, got %s", body)
	}
	if strings.Contains(body, ":null") {
		t.Fatalf("preview JSON must not contain null slices, got %s", body)
	}
}
