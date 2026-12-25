package notify

import (
	"context"
	"errors"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/outbox"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/ctlstore"
)

type failAttemptStore struct {
	base    port.Store
	failErr error
}

func (s *failAttemptStore) Read(ctx context.Context, fn func(Repo) error) error {
	return s.base.Read(ctx, func(tx port.Tx) error { return fn(tx) })
}

func (s *failAttemptStore) Write(ctx context.Context, fn func(Repo) error) error {
	return s.base.Write(ctx, func(tx port.Tx) error {
		return fn(&failAttemptTx{Tx: tx, failErr: s.failErr})
	})
}

type failAttemptTx struct {
	port.Tx
	failErr error
}

func (t *failAttemptTx) RecordAttempt(a dn.DeliveryAttempt) error {
	if t.failErr != nil {
		return t.failErr
	}
	return t.Tx.RecordAttempt(a)
}

type notifySQLUOW struct{ store port.Store }

func (u notifySQLUOW) Read(ctx context.Context, fn func(Repo) error) error {
	return u.store.Read(ctx, func(tx port.Tx) error { return fn(tx) })
}

func (u notifySQLUOW) Write(ctx context.Context, fn func(Repo) error) error {
	return u.store.Write(ctx, func(tx port.Tx) error { return fn(tx) })
}

type notifyOutboxStore struct{ store port.Store }

func (s notifyOutboxStore) ClaimDueOutbox(ctx context.Context, now int64, leaseToken string, leaseUntil int64, limit int) ([]outbox.Record, error) {
	var out []outbox.Record
	err := s.store.Write(ctx, func(tx port.Tx) error {
		var err error
		out, err = tx.ClaimDueOutbox(now, leaseToken, leaseUntil, limit)
		return err
	})
	return out, err
}

func (s notifyOutboxStore) MarkOutboxSent(ctx context.Context, id, leaseToken string, now int64) error {
	return s.store.Write(ctx, func(tx port.Tx) error { return tx.MarkOutboxSent(id, leaseToken, now) })
}

func (s notifyOutboxStore) MarkOutboxRetry(ctx context.Context, id, leaseToken string, attempts int, nextAttemptAt int64, lastErr string, now int64) error {
	return s.store.Write(ctx, func(tx port.Tx) error {
		return tx.MarkOutboxRetry(id, leaseToken, attempts, nextAttemptAt, lastErr, now)
	})
}

func (s notifyOutboxStore) MarkOutboxDead(ctx context.Context, id, leaseToken string, attempts int, lastErr string, now int64) error {
	return s.store.Write(ctx, func(tx port.Tx) error {
		return tx.MarkOutboxDead(id, leaseToken, attempts, lastErr, now)
	})
}

func (s notifyOutboxStore) ResetLeasedOutbox(ctx context.Context, now int64) (int64, error) {
	var n int64
	err := s.store.Write(ctx, func(tx port.Tx) error {
		var err error
		n, err = tx.ResetLeasedOutbox(now)
		return err
	})
	return n, err
}

func seedDeadDelivery(t *testing.T, st port.Store, deliveryID string) {
	t.Helper()
	ctx := context.Background()
	now := int64(1_700_000_000)
	if err := st.Write(ctx, func(tx port.Tx) error {
		if err := tx.CreateChannel(dn.Channel{
			ID: "ch-1", Name: "ops", Kind: dn.ChannelWebhook, Enabled: true,
			Config: dn.WebhookConfig{URL: "https://example.invalid/hook"}, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return err
		}
		if _, _, err := tx.UpsertSignal(dn.SignalRecord{
			ID: "sig-1", Origin: dn.OriginLocal, Topic: api.TopicMonitorAlert, Severity: dn.Warn,
			State: dn.StateFiring, Fingerprint: "fp-1", DedupeKey: "dk-1", Subject: "api",
			Title: dn.T("t"), Body: dn.T("b"), OccurredAt: now, ReceivedAt: now,
		}); err != nil {
			return err
		}
		return tx.EnqueueDelivery(dn.DeliveryRecord{
			ID: deliveryID, ChannelID: "ch-1", SignalID: "sig-1", GroupKey: "g1",
			State: dn.DeliveryDead, Attempt: 6, NextAttemptAt: now,
			CreatedAt: now, UpdatedAt: now,
		})
	}); err != nil {
		t.Fatalf("seedDeadDelivery: %v", err)
	}
}

func TestDLQReplayAndDiscardPropagateRecordAttemptErrorAndEnqueueOutbox(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clk := clock.System{}
	idGen := ids.Random{Clock: clk}

	t.Run("RecordAttempt error rolls back Replay and enqueues no outbox", func(t *testing.T) {
		t.Parallel()
		st := ctlstore.New(t, "k1")
		seedDeadDelivery(t, st, "del-1")
		attemptBoom := errors.New("disk error inserting attempt")
		m := &Module{
			Env:   module.Env{Clock: clk, IDs: idGen},
			Store: &failAttemptStore{base: st, failErr: attemptBoom},
		}
		_, err := m.deliveryReplay(module.TypedCall[api.NotifyDeliveryBatchParams]{
			Call:   &module.Call{Ctx: ctx, Caller: module.Caller{User: "admin"}},
			Params: &api.NotifyDeliveryBatchParams{IDs: []string{"del-1"}},
		})
		if !errors.Is(err, attemptBoom) {
			t.Fatalf("expected %v, got %v", attemptBoom, err)
		}
		var rec dn.DeliveryRecord
		var claimed []outbox.Record
		if err := st.Write(ctx, func(tx port.Tx) error {
			var err error
			rec, _, err = tx.GetDelivery("del-1")
			if err != nil {
				return err
			}
			claimed, err = tx.ClaimDueOutbox(clk.Now().Unix()+100, "tok", clk.Now().Unix()+200, 10)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if rec.State != dn.DeliveryDead {
			t.Fatalf("expected delivery to remain dead after rollback, got %s", rec.State)
		}
		if len(claimed) != 0 {
			t.Fatalf("expected 0 outbox records after rollback, got %d", len(claimed))
		}
	})

	t.Run("RecordAttempt error rolls back Discard and enqueues no outbox", func(t *testing.T) {
		t.Parallel()
		st := ctlstore.New(t, "k1")
		seedDeadDelivery(t, st, "del-2")
		attemptBoom := errors.New("disk error inserting discard attempt")
		m := &Module{
			Env:   module.Env{Clock: clk, IDs: idGen},
			Store: &failAttemptStore{base: st, failErr: attemptBoom},
		}
		_, err := m.deliveryDiscard(module.TypedCall[api.NotifyDeliveryBatchParams]{
			Call:   &module.Call{Ctx: ctx, Caller: module.Caller{User: "admin"}},
			Params: &api.NotifyDeliveryBatchParams{IDs: []string{"del-2"}, Reason: "obsolete"},
		})
		if !errors.Is(err, attemptBoom) {
			t.Fatalf("expected %v, got %v", attemptBoom, err)
		}
		var rec dn.DeliveryRecord
		if err := st.Read(ctx, func(tx port.Tx) error {
			var err error
			rec, _, err = tx.GetDelivery("del-2")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if rec.State != dn.DeliveryDead {
			t.Fatalf("expected delivery to remain dead after rollback, got %s", rec.State)
		}
	})

	t.Run("happy path Replay enqueues outbox and Discard persists state without no-op outbox", func(t *testing.T) {
		t.Parallel()
		st := ctlstore.New(t, "k1")
		seedDeadDelivery(t, st, "del-3")
		if err := st.Write(ctx, func(tx port.Tx) error {
			return tx.EnqueueDelivery(dn.DeliveryRecord{
				ID: "del-4", ChannelID: "ch-1", SignalID: "sig-1", GroupKey: "g1",
				State: dn.DeliveryDead, Attempt: 6, NextAttemptAt: 1_700_000_000,
				CreatedAt: 1_700_000_000, UpdatedAt: 1_700_000_000,
			})
		}); err != nil {
			t.Fatal(err)
		}
		relay := outbox.NewRelay(outbox.Config{
			Store: notifyOutboxStore{store: st},
			Now:   clk.Now,
			NewID: idGen.New,
		})
		m := &Module{
			Env:    module.Env{Clock: clk, IDs: idGen},
			Store:  notifySQLUOW{store: st},
			Outbox: relay,
		}
		m.RegisterOutbox(relay)

		if _, err := m.deliveryReplay(module.TypedCall[api.NotifyDeliveryBatchParams]{
			Call:   &module.Call{Ctx: ctx, Caller: module.Caller{User: "admin"}},
			Params: &api.NotifyDeliveryBatchParams{IDs: []string{"del-3"}},
		}); err != nil {
			t.Fatalf("deliveryReplay: %v", err)
		}
		if _, err := m.deliveryDiscard(module.TypedCall[api.NotifyDeliveryBatchParams]{
			Call:   &module.Call{Ctx: ctx, Caller: module.Caller{User: "admin"}},
			Params: &api.NotifyDeliveryBatchParams{IDs: []string{"del-4"}, Reason: "dup"},
		}); err != nil {
			t.Fatalf("deliveryDiscard: %v", err)
		}

		// Only Replay enqueues an outbox record (TopicDLQReplayed); Discard has no downstream outbox consumer.
		n, err := relay.ProcessOnce(ctx)
		if err != nil || n != 1 {
			t.Fatalf("expected 1 outbox record processed (replay only), got (%d, %v)", n, err)
		}
		var rec dn.DeliveryRecord
		if err := st.Read(ctx, func(tx port.Tx) error {
			var err error
			rec, _, err = tx.GetDelivery("del-4")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if rec.State != dn.DeliveryCancelled {
			t.Fatalf("expected del-4 to be discarded, got %s", rec.State)
		}
	})
}
