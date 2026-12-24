package e2e_test

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/slack"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/smtp"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/telegram"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/webhook"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/netguard"
)

func isFaultInvalid(err error) bool { return errors.Is(err, fault.Invalid) }

func startLocalPlainSMTP(t *testing.T) (int, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var delivered atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				w := bufio.NewWriter(c)
				say := func(s string) { _, _ = w.WriteString(s + "\r\n"); _ = w.Flush() }
				say("220 local.smtp ESMTP")
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					up := strings.ToUpper(strings.TrimRight(line, "\r\n"))
					switch {
					case strings.HasPrefix(up, "EHLO"):
						say("250 local.smtp")
					case up == "DATA":
						say("354 Go ahead")
						for {
							dl, err := r.ReadString('\n')
							if err != nil {
								return
							}
							if strings.TrimRight(dl, "\r\n") == "." {
								break
							}
						}
						delivered.Add(1)
						say("250 OK")
					case up == "QUIT":
						say("221 Bye")
						return
					default:
						say("250 OK")
					}
				}
			}(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, &delivered
}

// P0-1: All 4 channel kinds (webhook, slack, telegram, smtp) support full CRUD,
// config validation on create & update, and real end-to-end delivery.
func TestAudit_AllFourChannelKindsCRUDAndE2EDelivery(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-ch4")
	ctx := context.Background()

	var whHits, slHits, tgHits atomic.Int32
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/webhook"):
			whHits.Add(1)
		case strings.HasPrefix(r.URL.Path, "/slack"):
			slHits.Add(1)
		case strings.HasPrefix(r.URL.Path, "/bot"):
			tgHits.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()

	smtpPort, smtpHits := startLocalPlainSMTP(t)
	guard := netguard.New(netguard.Config{
		AllowLoopback: true,
		TLSConfig:     tlsSrv.Client().Transport.(*http.Transport).TLSClientConfig.Clone(),
	})
	h.hubMod.Senders = map[dn.ChannelKind]port.ChannelSender{
		dn.ChannelWebhook:  &webhook.Sender{Guard: guard},
		dn.ChannelSlack:    &slack.Sender{Guard: guard},
		dn.ChannelTelegram: &telegram.Sender{Guard: guard, BaseURL: tlsSrv.URL},
		dn.ChannelSMTP:     &smtp.Sender{Guard: guard},
	}

	// Invalid configs must be rejected on create (ParseChannelConfig + Validate).
	if _, err := callNotify(t, h.hubMod, api.OpNotifyChannelCreate, &api.NotifyChannelCreateParams{
		Name: "bad-wh", Kind: "webhook", Config: json.RawMessage(`{"url":"http://insecure.example.com/hook"}`),
	}); !isFaultInvalid(err) {
		t.Fatalf("expected fault.Invalid for http:// webhook, got %v", err)
	}
	if _, err := callNotify(t, h.hubMod, api.OpNotifyChannelCreate, &api.NotifyChannelCreateParams{
		Name: "bad-tg", Kind: "telegram", Config: json.RawMessage(`{"chat_id":""}`),
		Secret: json.RawMessage(`{"bot_token":"123:ABC"}`),
	}); !isFaultInvalid(err) {
		t.Fatalf("expected fault.Invalid for empty telegram chat_id, got %v", err)
	}
	if _, err := callNotify(t, h.hubMod, api.OpNotifyChannelCreate, &api.NotifyChannelCreateParams{
		Name: "bad-smtp", Kind: "smtp", Config: json.RawMessage(`{"host":"mail.example.com","port":99999,"from":"a@b.com","to":["c@d.com"]}`),
	}); !isFaultInvalid(err) {
		t.Fatalf("expected fault.Invalid for bad smtp port, got %v", err)
	}

	// Create all 4 valid channels.
	createCh := func(p *api.NotifyChannelCreateParams) api.NotifyChannelInfo {
		res, err := callNotify(t, h.hubMod, api.OpNotifyChannelCreate, p)
		if err != nil {
			t.Fatalf("create %s (%s): %v", p.Name, p.Kind, err)
		}
		return res.(api.NotifyChannelInfo)
	}
	chWH := createCh(&api.NotifyChannelCreateParams{
		Name: "ch-wh", Kind: "webhook",
		Config: json.RawMessage(fmt.Sprintf(`{"url":%q}`, tlsSrv.URL+"/webhook")),
	})
	chSL := createCh(&api.NotifyChannelCreateParams{
		Name: "ch-sl", Kind: "slack",
		Config: json.RawMessage(`{"locale":"en"}`),
		Secret: json.RawMessage(fmt.Sprintf(`{"webhook_url":%q}`, tlsSrv.URL+"/slack/secret")),
	})
	chTG := createCh(&api.NotifyChannelCreateParams{
		Name: "ch-tg", Kind: "telegram",
		Config: json.RawMessage(`{"chat_id":"-100999","locale":"en"}`),
		Secret: json.RawMessage(`{"bot_token":"12345:Valid_Token-1"}`),
	})
	chSMTP := createCh(&api.NotifyChannelCreateParams{
		Name: "ch-smtp", Kind: "smtp",
		Config: json.RawMessage(fmt.Sprintf(`{"host":"127.0.0.1","port":%d,"from":"alerts@local.test","to":["ops@local.test"],"tls_mode":"plain_local_only"}`, smtpPort)),
	})

	// List & Get all 4 channels (must not fail ParseChannelConfig).
	listRes, err := callNotify(t, h.hubMod, api.OpNotifyChannelList, &api.Empty{})
	if err != nil {
		t.Fatalf("channelList failed: %v", err)
	}
	if len(listRes.(api.NotifyChannelListResult).Channels) < 4 {
		t.Fatalf("expected >=4 channels in list, got %d", len(listRes.(api.NotifyChannelListResult).Channels))
	}
	for _, id := range []string{chWH.ID, chSL.ID, chTG.ID, chSMTP.ID} {
		if _, err := callNotify(t, h.hubMod, api.OpNotifyChannelGet, &api.NotifyChannelIDParams{ID: id}); err != nil {
			t.Fatalf("channelGet(%s) failed: %v", id, err)
		}
	}

	// Update must also run Validate().
	if _, err := callNotify(t, h.hubMod, api.OpNotifyChannelUpdate, &api.NotifyChannelUpdateParams{
		ID: chTG.ID, Config: json.RawMessage(`{"chat_id":""}`),
	}); !isFaultInvalid(err) {
		t.Fatalf("expected fault.Invalid on bad telegram update, got %v", err)
	}
	if _, err := callNotify(t, h.hubMod, api.OpNotifyChannelUpdate, &api.NotifyChannelUpdateParams{
		ID: chTG.ID, Config: json.RawMessage(`{"chat_id":"-100888","locale":"zh-CN"}`),
	}); err != nil {
		t.Fatalf("valid telegram update failed: %v", err)
	}

	// Route matching all 4 channels and deliver end-to-end.
	if _, err := callNotify(t, h.hubMod, api.OpNotifyRouteCreate, &api.NotifyRouteCreateParams{
		Name: "all-4", Priority: 1,
		ChannelIDs: []string{chWH.ID, chSL.ID, chTG.ID, chSMTP.ID},
	}); err != nil {
		t.Fatalf("routeCreate: %v", err)
	}
	if err := h.hubMod.Emit(ctx, dn.AlertSignal{
		Origin: dn.OriginLocal, NodeID: "node-ch4", Topic: "svc.down",
		Severity: dn.Critical, State: dn.StateFiring, Fingerprint: "fp-all4",
		Subject: "api", Title: rawText("api down"), Audience: dn.Audience{Kind: dn.Admins},
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.hubMod.ProcessDeliveries(ctx); err != nil {
		t.Fatal(err)
	}
	if whHits.Load() != 1 || slHits.Load() != 1 || tgHits.Load() != 1 || smtpHits.Load() != 1 {
		t.Fatalf("expected 1 hit each, got wh=%d sl=%d tg=%d smtp=%d", whHits.Load(), slHits.Load(), tgHits.Load(), smtpHits.Load())
	}
}

type scriptedSender struct {
	mu      sync.Mutex
	results []error
	calls   int
}

func (*scriptedSender) Kind() dn.ChannelKind { return dn.ChannelWebhook }
func (s *scriptedSender) Send(_ context.Context, _ dn.Channel, _ []byte, _ dn.DeliveryMessage) (port.SendResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := s.calls
	s.calls++
	if idx < len(s.results) && s.results[idx] != nil {
		return port.SendResult{StatusCode: 503}, s.results[idx]
	}
	return port.SendResult{StatusCode: 200}, nil
}

// P0-3: Half-open probe slot must NEVER deadlock after permanent 4xx or local failure.
func TestAudit_CircuitBreakerHalfOpenRecoversAfterPermanent4xx(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-cb")
	ctx := context.Background()

	// 5 transient failures -> Open; then 1 permanent 4xx during HalfOpen -> must release probe;
	// then 1 success -> Closed!
	snd := &scriptedSender{
		results: []error{
			&dn.DeliveryError{StatusCode: 503, Permanent: false, Err: errors.New("503")},
			&dn.DeliveryError{StatusCode: 503, Permanent: false, Err: errors.New("503")},
			&dn.DeliveryError{StatusCode: 503, Permanent: false, Err: errors.New("503")},
			&dn.DeliveryError{StatusCode: 503, Permanent: false, Err: errors.New("503")},
			&dn.DeliveryError{StatusCode: 503, Permanent: false, Err: errors.New("503")},
			&dn.DeliveryError{StatusCode: 400, Permanent: true, Err: errors.New("bad payload")},
			nil, // next probe succeeds and closes breaker!
		},
	}
	h.hubMod.Senders[dn.ChannelWebhook] = snd

	for i := range 5 {
		_ = h.hubMod.Emit(ctx, dn.AlertSignal{
			Origin: dn.OriginLocal, NodeID: "node-cb", Topic: fmt.Sprintf("t%d", i),
			Severity: dn.Error, State: dn.StateFiring, Fingerprint: fmt.Sprintf("fp-cb-%d", i),
			Subject: "s", Title: rawText("err"), Audience: dn.Audience{Kind: dn.Admins},
		})
		_ = h.hubMod.ProcessDeliveries(ctx)
	}

	// Circuit is now Open; advance past 30s OpenDuration into HalfOpen.
	h.hubClk.Advance(35 * time.Second)
	_ = h.hubMod.Emit(ctx, dn.AlertSignal{
		Origin: dn.OriginLocal, NodeID: "node-cb", Topic: "t-perm",
		Severity: dn.Error, State: dn.StateFiring, Fingerprint: "fp-cb-perm",
		Subject: "s", Title: rawText("perm"), Audience: dn.Audience{Kind: dn.Admins},
	})
	_ = h.hubMod.ProcessDeliveries(ctx) // hits 400 Permanent; defer probe.Release() frees half-open slot!

	// Immediately emit another signal; if HalfOpen were stuck, this would be rescheduled as "circuit breaker open".
	_ = h.hubMod.Emit(ctx, dn.AlertSignal{
		Origin: dn.OriginLocal, NodeID: "node-cb", Topic: "t-ok",
		Severity: dn.Error, State: dn.StateFiring, Fingerprint: "fp-cb-ok",
		Subject: "s", Title: rawText("ok"), Audience: dn.Audience{Kind: dn.Admins},
	})
	_ = h.hubMod.ProcessDeliveries(ctx)

	if snd.calls < 7 {
		t.Fatalf("expected >=7 calls (including recovery probe after permanent 4xx), got %d", snd.calls)
	}
	statusRes, err := callNotify(t, h.hubMod, api.OpNotifyPipelineStatus, &api.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range statusRes.(api.NotifyPipelineStatusResult).Kinds {
		if k.OpenCircuits != 0 {
			t.Fatalf("expected 0 open circuits after recovery, got %+v", k)
		}
	}
}

// P0-4: Fingerprint-less one-shot events do not count toward active signal cap and are pruned.
func TestAudit_FingerprintlessEventsExcludedFromActiveCapAndPruned(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-fp")
	ctx := context.Background()

	for i := range 10 {
		if err := h.hubMod.Emit(ctx, dn.AlertSignal{
			Origin: dn.OriginLocal, NodeID: "node-fp", Topic: "audit.oneshot",
			Severity: dn.Info, State: dn.StateFiring,
			Subject: fmt.Sprintf("ev-%d", i), Title: rawText("one-shot"),
			Audience: dn.Audience{Kind: dn.Admins},
		}); err != nil {
			t.Fatal(err)
		}
	}

	var nodeAct, globAct int64
	_ = h.hubStore.Read(ctx, func(tx port.Tx) error {
		var err error
		nodeAct, globAct, err = tx.CountActiveSignals("node-fp")
		return err
	})
	if nodeAct != 0 || globAct != 0 {
		t.Fatalf("fingerprint-less events must not count as active signals, got node=%d global=%d", nodeAct, globAct)
	}

	// Fingerprinted signal still counts accurately.
	_ = h.hubMod.Emit(ctx, dn.AlertSignal{
		Origin: dn.OriginLocal, NodeID: "node-fp", Topic: "disk.full",
		Severity: dn.Error, State: dn.StateFiring, Fingerprint: "fp-real",
		Subject: "sda", Title: rawText("disk"), Audience: dn.Audience{Kind: dn.Admins},
	})
	statusRes, err := callNotify(t, h.hubMod, api.OpNotifyPipelineStatus, &api.Empty{})
	if err != nil {
		t.Fatalf("notify.pipeline.status: %v", err)
	}
	if got := statusRes.(api.NotifyPipelineStatusResult).ActiveSignals; got != 1 {
		t.Fatalf("PipelineStatus ActiveSignals = %d, want 1", got)
	}

	// Advance past retention and Prune -> old fingerprint-less rows are deleted.
	h.hubClk.Advance(91 * 24 * time.Hour)
	if err := h.hubMod.Prune(ctx); err != nil {
		t.Fatal(err)
	}
	rawDB, err := sql.Open("sqlite", h.hubPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()
	var oneshotCount int
	if err := rawDB.QueryRow(`SELECT COUNT(*) FROM notify_signals WHERE fingerprint=''`).Scan(&oneshotCount); err != nil {
		t.Fatal(err)
	}
	if oneshotCount != 0 {
		t.Fatalf("expected old fingerprint-less signals to be pruned, got %d remaining", oneshotCount)
	}
}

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
func TestAudit_SpokeSnapshotInterruptionRecoveryAndLagEstimate(t *testing.T) {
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
func TestAudit_OverflowAutoResolveRetrySafe(t *testing.T) {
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

// P1-6: Escalation resets on resolve and resolved->pending clears last_sent_at.
func TestAudit_EscalationReArmsAndTransientAbsorptionWorksAfterResolve(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-esc-rearm")
	ctx := context.Background()

	// Create primary and escalation channels + route with EscalateAfterSec=60.
	chEsc, err := callNotify(t, h.hubMod, api.OpNotifyChannelCreate, &api.NotifyChannelCreateParams{
		Name: "esc-ch", Kind: "webhook", URL: "https://hooks.example.com/esc",
	})
	if err != nil {
		t.Fatal(err)
	}
	escID := chEsc.(api.NotifyChannelInfo).ID
	listRes, err := callNotify(t, h.hubMod, api.OpNotifyChannelList, &api.Empty{})
	if err != nil {
		t.Fatalf("notify.channel.list: %v", err)
	}
	var primaryID string
	for _, c := range listRes.(api.NotifyChannelListResult).Channels {
		if c.ID != escID {
			primaryID = c.ID
		}
	}
	if _, err := callNotify(t, h.hubMod, api.OpNotifyRouteCreate, &api.NotifyRouteCreateParams{
		Name: "esc-route", Priority: 1,
		ChannelIDs: []string{primaryID}, GroupWaitSec: 10,
		EscalateAfterSec: 60, EscalateChannelIDs: []string{escID},
	}); err != nil {
		t.Fatal(err)
	}

	// Cycle 1: Fire -> Send -> Escalate (fired) -> Resolve.
	sig := dn.AlertSignal{
		Origin: dn.OriginLocal, NodeID: "node-esc-rearm", Topic: "db.down",
		Severity: dn.Critical, State: dn.StateFiring, Fingerprint: "fp-esc-rearm",
		Subject: "pg", Title: rawText("pg down"), Audience: dn.Audience{Kind: dn.Admins},
	}
	_ = h.hubMod.Emit(ctx, sig)
	h.hubClk.Advance(15 * time.Second)
	_ = h.hubMod.ProcessDeliveries(ctx) // primary sent (1)
	h.hubClk.Advance(60 * time.Second)
	_ = h.hubMod.ProcessDeliveries(ctx) // escalation armed->fired + sent (2)
	if h.sender.Count() != 2 {
		t.Fatalf("cycle 1 expected 2 sends (primary+escalation), got %d", h.sender.Count())
	}
	_ = h.hubMod.Emit(ctx, dn.ResolveSignal("fp-esc-rearm"))

	// Cycle 2: Re-fire and immediately resolve before GroupWait -> MUST be absorbed (last_sent_at cleared!).
	h.sender.Reset()
	_ = h.hubMod.Emit(ctx, sig)
	_ = h.hubMod.Emit(ctx, dn.ResolveSignal("fp-esc-rearm"))
	h.hubClk.Advance(15 * time.Second)
	_ = h.hubMod.ProcessDeliveries(ctx)
	if h.sender.Count() != 0 {
		t.Fatalf("cycle 2 transient re-fire should have been absorbed (0 sends), got %d", h.sender.Count())
	}

	// Cycle 3: Re-fire and stay firing -> MUST re-arm and fire escalation again!
	_ = h.hubMod.Emit(ctx, sig)
	h.hubClk.Advance(15 * time.Second)
	_ = h.hubMod.ProcessDeliveries(ctx) // primary sent (1)
	h.hubClk.Advance(60 * time.Second)
	_ = h.hubMod.ProcessDeliveries(ctx) // escalation re-armed & fired (2)
	if h.sender.Count() != 2 {
		t.Fatalf("cycle 3 expected 2 sends (primary + re-armed escalation), got %d", h.sender.Count())
	}
}

// P1-7: Spoke mode Emit buffers to forward outbox and skips local routing/deliveries.
func TestAudit_SpokeModeSkipsLocalRoutingAndDeliveries(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-spoke-skip")
	ctx := context.Background()

	// Configure a local channel + route on the Spoke DB and enable IsSpokeMode.
	chRes, err := callNotify(t, h.spokeMod, api.OpNotifyChannelCreate, &api.NotifyChannelCreateParams{
		Name: "local-ch", Kind: "webhook", URL: "https://hooks.example.com/local",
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

// P1-8: Custom GroupBy resolves cancel unsent deliveries by signal_id immediately,
// keeping group & escalation alive while a sibling signal is still firing.
func TestAudit_CustomGroupByCancelsBySignalIDAndPreservesSiblingEscalation(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-gb")
	ctx := context.Background()

	listRes, err := callNotify(t, h.hubMod, api.OpNotifyChannelList, &api.Empty{})
	if err != nil {
		t.Fatalf("notify.channel.list: %v", err)
	}
	chID := listRes.(api.NotifyChannelListResult).Channels[0].ID
	if _, err := callNotify(t, h.hubMod, api.OpNotifyRouteCreate, &api.NotifyRouteCreateParams{
		Name: "group-by-topic", Priority: 1,
		ChannelIDs: []string{chID}, GroupBy: []string{"topic"}, GroupWaitSec: 30,
		EscalateAfterSec: 90, EscalateChannelIDs: []string{chID},
	}); err != nil {
		t.Fatal(err)
	}

	// Two signals sharing the same custom group (topic=disk.warn).
	_ = h.hubMod.Emit(ctx, dn.AlertSignal{
		Origin: dn.OriginLocal, NodeID: "node-gb", Topic: "disk.warn",
		Severity: dn.Warn, State: dn.StateFiring, Fingerprint: "fp-s1",
		Subject: "sda", Title: rawText("sda"), Audience: dn.Audience{Kind: dn.Admins},
	})
	_ = h.hubMod.Emit(ctx, dn.AlertSignal{
		Origin: dn.OriginLocal, NodeID: "node-gb", Topic: "disk.warn",
		Severity: dn.Warn, State: dn.StateFiring, Fingerprint: "fp-s2",
		Subject: "sdb", Title: rawText("sdb"), Audience: dn.Audience{Kind: dn.Admins},
	})

	// Resolve s1 BEFORE GroupWait -> s1 delivery immediately cancelled, s2 stays queued!
	_ = h.hubMod.Emit(ctx, dn.ResolveSignal("fp-s1"))
	var ps dn.PipelineStats
	_ = h.hubStore.Read(ctx, func(tx port.Tx) error {
		var err error
		ps, err = tx.PipelineStatus()
		return err
	})
	if ps.QueueByState[dn.DeliveryCancelled] != 1 || ps.QueueByState[dn.DeliveryQueued] != 1 {
		t.Fatalf("expected 1 cancelled (s1) and 1 queued (s2), got %+v", ps.QueueByState)
	}

	// Advance past GroupWait -> s2 delivers; advance past EscalateAfter -> escalation still fires for s2!
	h.hubClk.Advance(35 * time.Second)
	_ = h.hubMod.ProcessDeliveries(ctx)
	if h.sender.Count() != 1 {
		t.Fatalf("expected only s2 delivered (1), got %d", h.sender.Count())
	}
	h.hubClk.Advance(60 * time.Second)
	_ = h.hubMod.ProcessDeliveries(ctx)
	if h.sender.Count() != 2 {
		t.Fatalf("expected sibling escalation to fire for s2 (total 2), got %d", h.sender.Count())
	}
}

// P2-1 & P2-NodeID: ListDeliveries composite cursor (created_at DESC, id DESC) + NotificationInfo.node_id.
func TestAudit_DeliveryCompositeCursorAndNotificationNodeID(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-cur")
	ctx := context.Background()

	// Emit 5 signals across distinct timestamps and verify node_id in inbox.
	for i := range 5 {
		h.hubClk.Advance(time.Second)
		_ = h.hubMod.Emit(ctx, dn.AlertSignal{
			Origin: dn.OriginLocal, NodeID: "node-cur", Topic: fmt.Sprintf("cur.%d", i),
			Severity: dn.Warn, State: dn.StateFiring, Fingerprint: fmt.Sprintf("fp-cur-%d", i),
			Subject: "sub", Title: rawText("cur"), Audience: dn.Audience{Kind: dn.Admins},
		})
	}

	// Check NotificationInfo.node_id via notify.list.
	h.hubMod.Summary = func(context.Context, module.Caller) ([]string, bool, error) { return nil, true, nil }
	listNotifRes, err := callNotify(t, h.hubMod, api.OpNotifyList, &api.NotifyListParams{Limit: 10})
	if err != nil {
		t.Fatalf("notify.list: %v", err)
	}
	notifs := listNotifRes.(api.NotifyListResult).Notifications
	if len(notifs) == 0 || notifs[0].NodeID != "node-cur" {
		t.Fatalf("expected NotificationInfo.NodeID == node-cur, got %+v", notifs)
	}

	// Paginate deliveries with Limit=2 using composite cursor.
	var seen []api.NotifyDeliveryInfo
	cursor := ""
	for range 5 {
		res, err := callNotify(t, h.hubMod, api.OpNotifyDeliveryList, &api.NotifyDeliveryListParams{
			Limit: 2, Cursor: cursor,
		})
		if err != nil {
			t.Fatalf("deliveryList(cursor=%q): %v", cursor, err)
		}
		page := res.(api.NotifyDeliveryListResult)
		seen = append(seen, page.Deliveries...)
		if page.NextCursor == "" {
			break
		}
		if !strings.Contains(page.NextCursor, ":") {
			t.Fatalf("expected composite cursor <created_at>:<id>, got %q", page.NextCursor)
		}
		cursor = page.NextCursor
	}
	if len(seen) != 5 {
		t.Fatalf("expected 5 total deliveries across pages, got %d", len(seen))
	}
	for i := 1; i < len(seen); i++ {
		prev, cur := seen[i-1], seen[i]
		if prev.CreatedAt < cur.CreatedAt || (prev.CreatedAt == cur.CreatedAt && prev.ID <= cur.ID) {
			t.Fatalf("deliveries out of (created_at DESC, id DESC) order at %d: prev=(%d,%s) cur=(%d,%s)",
				i, prev.CreatedAt, prev.ID, cur.CreatedAt, cur.ID)
		}
	}

	// Malformed cursor must return fault.Invalid.
	if _, err := callNotify(t, h.hubMod, api.OpNotifyDeliveryList, &api.NotifyDeliveryListParams{
		Cursor: "not-a-valid-cursor",
	}); !isFaultInvalid(err) {
		t.Fatalf("expected fault.Invalid for malformed cursor, got %v", err)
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
func TestAudit_OrthogonalOverflowConvergesAcrossHubRestartAndSnapshot(t *testing.T) {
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
func TestAudit_OrthogonalOverflowFirstContactAndMidSnapshot(t *testing.T) {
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
func TestAudit_HubRejectsForgedOverflowInStatesAsAbuse(t *testing.T) {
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

// P2: ListDeliveries cursor rejects negative timestamps and over-long ids.
func TestAudit_DeliveryCursorStrictValidation(t *testing.T) {
	t.Parallel()
	h := newForwardHarness(t, "node-cur-strict")
	for _, c := range []string{"-1:abc", "-9223372036854775808:abc", "10:" + strings.Repeat("x", 129), ":abc", "abc:def"} {
		if _, err := callNotify(t, h.hubMod, api.OpNotifyDeliveryList, &api.NotifyDeliveryListParams{Cursor: c}); !isFaultInvalid(err) {
			t.Fatalf("cursor %q: expected fault.Invalid, got %v", c, err)
		}
	}
	for _, c := range []string{"0:abc", "10:" + strings.Repeat("x", 128), "1750000000:dlv-1"} {
		if _, err := callNotify(t, h.hubMod, api.OpNotifyDeliveryList, &api.NotifyDeliveryListParams{Cursor: c}); err != nil {
			t.Fatalf("cursor %q: expected accepted, got %v", c, err)
		}
	}
}
