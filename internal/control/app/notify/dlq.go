package notify

import (
	"context"
	"encoding/json"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/outbox"
)

const (
	// TopicDLQReplayed is enqueued atomically with DLQ replay state transitions.
	TopicDLQReplayed = "notify.dlq.replayed"
	// TopicDLQDiscarded is enqueued atomically with DLQ discard state transitions.
	TopicDLQDiscarded = "notify.dlq.discarded"
)

type dlqOutboxPayload struct {
	DeliveryID string `json:"delivery_id"`
	AttemptID  string `json:"attempt_id"`
	Actor      string `json:"actor,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// RegisterOutbox binds durable DLQ replay/discard post-commit actions to relay r.
func (m *Module) RegisterOutbox(r *outbox.Relay) {
	r.Register(TopicDLQReplayed, func(_ context.Context, _ outbox.Record) error {
		if m.GroupWait <= 0 {
			m.wakeWorker()
		}
		return nil
	})
	r.Register(TopicDLQDiscarded, func(_ context.Context, _ outbox.Record) error {
		return nil
	})
}

func deliveryToAPI(d dn.DeliveryRecord) api.NotifyDeliveryInfo {
	return api.NotifyDeliveryInfo{
		ID:            d.ID,
		ChannelID:     d.ChannelID,
		SignalID:      d.SignalID,
		GroupKey:      d.GroupKey,
		State:         string(d.State),
		Attempt:       d.Attempt,
		NextAttemptAt: d.NextAttemptAt,
		LastError:     d.LastError,
		CreatedAt:     d.CreatedAt,
		UpdatedAt:     d.UpdatedAt,
	}
}

func attemptToAPI(a dn.DeliveryAttempt) api.NotifyDeliveryAttemptInfo {
	return api.NotifyDeliveryAttemptInfo{
		ID:         a.ID,
		DeliveryID: a.DeliveryID,
		Attempt:    a.Attempt,
		Outcome:    a.Outcome,
		StatusCode: a.StatusCode,
		Error:      a.Error,
		LatencyMS:  a.LatencyMS,
		At:         a.At,
	}
}

func (m *Module) deliveryList(c module.TypedCall[api.NotifyDeliveryListParams]) (any, error) {
	p := c.Params
	var rows []dn.DeliveryRecord
	var next string
	if err := m.Store.Read(c.Ctx, func(tx Repo) error {
		var err error
		rows, next, err = tx.ListDeliveries(port.DeliveryFilter{
			State:     p.State,
			ChannelID: p.ChannelID,
			GroupKey:  p.GroupKey,
			Topic:     p.Topic,
			Cursor:    p.Cursor,
			Limit:     p.Limit,
		})
		return err
	}); err != nil {
		return nil, err
	}
	out := make([]api.NotifyDeliveryInfo, 0, len(rows))
	for _, r := range rows {
		out = append(out, deliveryToAPI(r))
	}
	return api.NotifyDeliveryListResult{Deliveries: out, NextCursor: next}, nil
}

func (m *Module) deliveryGet(c module.TypedCall[api.NotifyDeliveryIDParams]) (any, error) {
	p := c.Params
	var rec dn.DeliveryRecord
	var ok bool
	var attempts []dn.DeliveryAttempt
	if err := m.Store.Read(c.Ctx, func(tx Repo) error {
		var err error
		rec, ok, err = tx.GetDelivery(p.ID)
		if err != nil || !ok {
			return err
		}
		attempts, err = tx.ListDeliveryAttempts(p.ID)
		return err
	}); err != nil {
		return nil, err
	}
	if !ok {
		return nil, fault.New(fault.NotFound, "delivery %q not found", p.ID)
	}
	attOut := make([]api.NotifyDeliveryAttemptInfo, 0, len(attempts))
	for _, a := range attempts {
		attOut = append(attOut, attemptToAPI(a))
	}
	return api.NotifyDeliveryGetResult{
		Delivery: deliveryToAPI(rec),
		Attempts: attOut,
	}, nil
}

func (m *Module) deliveryReplay(c module.TypedCall[api.NotifyDeliveryBatchParams]) (any, error) {
	p := c.Params
	if len(p.IDs) == 0 {
		return nil, fault.New(fault.Invalid, "at least one delivery id is required")
	}
	if len(p.IDs) > dn.MaxDLQBatchSize {
		return nil, fault.New(fault.Invalid, "batch replay exceeds hard cap of %d ids", dn.MaxDLQBatchSize)
	}
	now := m.Env.Now().Unix()
	outcomes := make([]api.NotifyDeliveryBatchOutcome, 0, len(p.IDs))
	var replayedAny bool

	if err := m.Store.Write(c.Ctx, func(tx Repo) error {
		for _, id := range p.IDs {
			rec, ok, err := tx.GetDelivery(id)
			if err != nil {
				return err
			}
			if !ok {
				outcomes = append(outcomes, api.NotifyDeliveryBatchOutcome{ID: id, Status: "skipped", Reason: "not found"})
				continue
			}
			if rec.State != dn.DeliveryDead {
				outcomes = append(outcomes, api.NotifyDeliveryBatchOutcome{ID: id, Status: "skipped", Reason: "delivery is not in dead state"})
				continue
			}
			ch, chOK, err := tx.GetChannel(rec.ChannelID)
			if err != nil {
				return err
			}
			if !chOK || !ch.Enabled {
				outcomes = append(outcomes, api.NotifyDeliveryBatchOutcome{ID: id, Status: "skipped", Reason: "channel is disabled or deleted"})
				continue
			}
			replayed, err := tx.ReplayDelivery(id, now)
			if err != nil {
				return err
			}
			if !replayed {
				outcomes = append(outcomes, api.NotifyDeliveryBatchOutcome{ID: id, Status: "skipped", Reason: "state changed concurrently"})
				continue
			}
			attemptID := m.newID()
			if err := tx.RecordAttempt(dn.DeliveryAttempt{
				ID:         attemptID,
				DeliveryID: id,
				Attempt:    0,
				Outcome:    "replayed",
				Error:      "replayed by " + c.Caller.User,
				At:         now,
			}); err != nil {
				return err
			}
			raw, err := json.Marshal(dlqOutboxPayload{DeliveryID: id, AttemptID: attemptID, Actor: c.Caller.User})
			if err != nil {
				return err
			}
			if err := tx.EnqueueOutbox(outbox.NewRecord(m.newID(), TopicDLQReplayed, "notify:dlq:replay:"+attemptID, string(raw), now)); err != nil {
				return err
			}
			replayedAny = true
			outcomes = append(outcomes, api.NotifyDeliveryBatchOutcome{ID: id, Status: "replayed"})
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if replayedAny {
		if m.Outbox != nil {
			m.Outbox.Wake()
		}
		if m.GroupWait <= 0 {
			m.wakeWorker()
		}
	}
	return api.NotifyDeliveryBatchResult{Outcomes: outcomes}, nil
}

func (m *Module) deliveryDiscard(c module.TypedCall[api.NotifyDeliveryBatchParams]) (any, error) {
	p := c.Params
	if len(p.IDs) == 0 {
		return nil, fault.New(fault.Invalid, "at least one delivery id is required")
	}
	if len(p.IDs) > dn.MaxDLQBatchSize {
		return nil, fault.New(fault.Invalid, "batch discard exceeds hard cap of %d ids", dn.MaxDLQBatchSize)
	}
	now := m.Env.Now().Unix()
	outcomes := make([]api.NotifyDeliveryBatchOutcome, 0, len(p.IDs))
	var discardedAny bool

	if err := m.Store.Write(c.Ctx, func(tx Repo) error {
		for _, id := range p.IDs {
			discarded, err := tx.DiscardDelivery(id, p.Reason, now)
			if err != nil {
				return err
			}
			if !discarded {
				outcomes = append(outcomes, api.NotifyDeliveryBatchOutcome{ID: id, Status: "skipped", Reason: "not found or already terminal"})
				continue
			}
			attemptID := m.newID()
			if err := tx.RecordAttempt(dn.DeliveryAttempt{
				ID:         attemptID,
				DeliveryID: id,
				Attempt:    0,
				Outcome:    "discarded",
				Error:      p.Reason,
				At:         now,
			}); err != nil {
				return err
			}
			raw, err := json.Marshal(dlqOutboxPayload{DeliveryID: id, AttemptID: attemptID, Actor: c.Caller.User, Reason: p.Reason})
			if err != nil {
				return err
			}
			if err := tx.EnqueueOutbox(outbox.NewRecord(m.newID(), TopicDLQDiscarded, "notify:dlq:discard:"+attemptID, string(raw), now)); err != nil {
				return err
			}
			discardedAny = true
			outcomes = append(outcomes, api.NotifyDeliveryBatchOutcome{ID: id, Status: "discarded"})
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if discardedAny && m.Outbox != nil {
		m.Outbox.Wake()
	}
	return api.NotifyDeliveryBatchResult{Outcomes: outcomes}, nil
}
