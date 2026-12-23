package notify

import (
	"context"
	"errors"
	"fmt"
	"time"

	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/resilience"
)

var deliveryBackoff = resilience.BackoffConfig{
	Base:           10 * time.Second,
	Max:            15 * time.Minute,
	JitterFraction: 0.25,
}

// ProcessDeliveries claims and executes due deliveries from the outbox.
// All secret opening, template/i18n rendering, and outbound network I/O run
// strictly OUTSIDE Store.Write transactions.
func (m *Module) ProcessDeliveries(ctx context.Context) error {
	m.ensureInit()
	if err := m.ProcessEscalations(ctx); err != nil {
		m.log().Error("escalation pass error", "err", err)
	}
	if err := m.ProcessRepeats(ctx); err != nil {
		m.log().Error("repeat pass error", "err", err)
	}
	for {
		now := m.Env.Now().Unix()
		var due []dn.DeliveryRecord
		if err := m.Store.Read(ctx, func(tx Repo) error {
			var err error
			due, err = tx.ListDueDeliveries(now, deliveryBatch)
			return err
		}); err != nil {
			return err
		}
		if len(due) == 0 {
			return nil
		}
		for _, item := range due {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err := m.processOne(ctx, item); err != nil {
				m.log().Error("delivery step error", "delivery", item.ID, "err", err)
			}
		}
		if len(due) < deliveryBatch {
			return nil
		}
	}
}

func (m *Module) processOne(ctx context.Context, item dn.DeliveryRecord) error {
	if _, loaded := m.inflight.LoadOrStore(item.ID, struct{}{}); loaded {
		return nil
	}
	defer m.inflight.Delete(item.ID)

	nowTime := m.Env.Now()
	now := nowTime.Unix()
	leaseToken := m.newID()
	leaseUntil := now + int64(deliveryLease.Seconds())

	// 1. Atomically claim lease inside short write tx; also fetch channel & signal.
	var claimed bool
	var ch dn.Channel
	var chFound bool
	var sig dn.SignalRecord
	var sigFound bool
	if err := m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
		var err error
		claimed, err = tx.ClaimDelivery(item.ID, leaseToken, now, leaseUntil)
		if err != nil || !claimed {
			return err
		}
		ch, chFound, err = tx.GetChannel(item.ChannelID)
		if err != nil {
			return err
		}
		sig, sigFound, err = tx.GetSignal(item.SignalID)
		return err
	}); err != nil || !claimed {
		return err
	}

	// 2. If channel was deleted or disabled, cancel immediately (no infinite retry loop).
	if !chFound || !ch.Enabled {
		reason := "channel deleted"
		if chFound && !ch.Enabled {
			reason = "channel disabled"
		}
		return m.cancelWithLease(ctx, item.ID, leaseToken, reason)
	}
	if !sigFound {
		return m.cancelWithLease(ctx, item.ID, leaseToken, "signal missing")
	}
	// TOCTOU defense: re-check signal state, active silences, and active inhibitions right before send!
	if sig.State == dn.StateResolved {
		return m.cancelWithLease(ctx, item.ID, leaseToken, "signal resolved before delivery")
	}
	var suppressedReason string
	_ = m.Store.Read(ctx, func(tx Repo) error {
		ps, sources, err := loadPolicySet(tx)
		if err != nil {
			return err
		}
		labels := signalLabels(sig)
		if sid, ok := ps.IsSilenced(labels, now); ok {
			suppressedReason = "silenced by " + sid
			return nil
		}
		if rid, _, ok := ps.IsInhibited(sig.Fingerprint, labels, sources); ok {
			suppressedReason = "inhibited by " + rid
		}
		return nil
	})
	if suppressedReason != "" {
		return m.cancelWithLease(ctx, item.ID, leaseToken, suppressedReason)
	}

	sender := m.Senders[ch.Kind]
	if sender == nil {
		return m.cancelWithLease(ctx, item.ID, leaseToken, fmt.Sprintf("no sender for kind %s", ch.Kind))
	}

	// 3. Rate limiter BEFORE circuit breaker so local throttling never consumes a half-open probe slot.
	if !m.sendLimiter.Allow(ch.ID, nowTime) {
		return m.rescheduleWithLease(ctx, item, leaseToken, now+5, "channel rate limited")
	}
	probe, allowed := m.breaker.Allow(ch.ID, nowTime)
	if !allowed {
		return m.rescheduleWithLease(ctx, item, leaseToken, now+30, "circuit breaker open")
	}
	defer probe.Release()

	// 4. Outside any DB transaction: open secret, render localized text, send via netguard.
	secretBytes, err := m.openChannelSecret(ch.Kind, ch.ID, ch.SecretSealed)
	if err != nil {
		return m.finalizeFailure(ctx, item, ch, leaseToken, 0, true, "", err, 0)
	}
	locale := ch.Config.LocaleCode()
	msg := dn.DeliveryMessage{
		IdempotencyKey: item.ID,
		Signal:         sig,
		TitleRendered:  renderText(locale, sig.Title),
		BodyRendered:   renderText(locale, sig.Body),
		Timestamp:      now,
	}

	start := m.Env.Now()
	sendRes, sendErr := sender.Send(ctx, ch, secretBytes, msg)
	latencyMS := m.Env.Now().Sub(start).Milliseconds()

	if sendErr == nil {
		probe.Success()
		m.recordDeliveryMetric(ch.Kind, "sent")
		return m.finalizeSuccess(ctx, item, leaseToken, sendRes.StatusCode, latencyMS)
	}

	var derr *dn.DeliveryError
	permanent := false
	statusCode := sendRes.StatusCode
	retryAfter := sendRes.RetryAfter
	if errors.As(sendErr, &derr) {
		permanent = derr.Permanent
		if derr.StatusCode != 0 {
			statusCode = derr.StatusCode
		}
		if derr.RetryAfter != "" {
			retryAfter = derr.RetryAfter
		}
	}
	if !permanent {
		probe.Failure(m.Env.Now())
	}
	return m.finalizeFailure(ctx, item, ch, leaseToken, statusCode, permanent, retryAfter, sendErr, latencyMS)
}

func (m *Module) cancelWithLease(ctx context.Context, id, leaseToken, reason string) error {
	now := m.Env.Now().Unix()
	return m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
		_, err := tx.CancelDelivery(id, leaseToken, reason, now)
		return err
	})
}

func (m *Module) rescheduleWithLease(ctx context.Context, item dn.DeliveryRecord, leaseToken string, nextAt int64, reason string) error {
	now := m.Env.Now().Unix()
	return m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
		_, err := tx.CompleteDelivery(item.ID, leaseToken, dn.DeliveryQueued, reason, nextAt, item.Attempt, now)
		return err
	})
}

func (m *Module) finalizeSuccess(ctx context.Context, item dn.DeliveryRecord, leaseToken string, statusCode int, latencyMS int64) error {
	now := m.Env.Now().Unix()
	attempt := item.Attempt + 1
	return m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
		ok, err := tx.CompleteDelivery(item.ID, leaseToken, dn.DeliverySent, "", 0, attempt, now)
		if err != nil || !ok {
			return err
		}
		if err := tx.MarkGroupSent(item.GroupKey, now); err != nil {
			return err
		}
		return tx.RecordAttempt(dn.DeliveryAttempt{
			ID:         m.newID(),
			DeliveryID: item.ID,
			Attempt:    attempt,
			Outcome:    "sent",
			StatusCode: statusCode,
			LatencyMS:  latencyMS,
			At:         now,
		})
	})
}

func (m *Module) finalizeFailure(ctx context.Context, item dn.DeliveryRecord, ch dn.Channel, leaseToken string, statusCode int, permanent bool, retryAfter string, sendErr error, latencyMS int64) error {
	nowTime := m.Env.Now()
	now := nowTime.Unix()
	attempt := item.Attempt + 1
	safeMsg := dn.SafeError(sendErr.Error())

	nextState := dn.DeliveryFailed
	var nextAt int64
	if permanent || attempt >= maxDeliveryAttempts {
		nextState = dn.DeliveryDead
		m.recordDeliveryMetric(ch.Kind, "dead")
	} else {
		m.recordDeliveryMetric(ch.Kind, "failed")
		delay, ok := resilience.ParseRetryAfter(retryAfter, nowTime, 15*time.Minute)
		if !ok {
			sample := float64(m.jitterSeq.Add(1)%100) / 100.0
			delay = deliveryBackoff.Delay(attempt-1, sample)
		}
		nextAt = now + max(int64(delay.Seconds()), 1)
	}

	var completed bool
	if err := m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
		var err error
		completed, err = tx.CompleteDelivery(item.ID, leaseToken, nextState, safeMsg, nextAt, attempt, now)
		if err != nil || !completed {
			return err
		}
		return tx.RecordAttempt(dn.DeliveryAttempt{
			ID:         m.newID(),
			DeliveryID: item.ID,
			Attempt:    attempt,
			Outcome:    string(nextState),
			StatusCode: statusCode,
			Error:      safeMsg,
			LatencyMS:  latencyMS,
			At:         now,
		})
	}); err != nil || !completed {
		return err
	}

	if nextState == dn.DeliveryDead {
		// Anti-loop signal: notify.delivery.dead writes to inbox ONLY.
		_ = m.Emit(ctx, dn.AlertSignal{
			Origin:    dn.OriginSystem,
			Topic:     "notify.delivery.dead",
			Severity:  dn.Error,
			State:     dn.StateFiring,
			Subject:   ch.Name,
			DedupeKey: "notify.delivery.dead:" + ch.ID,
			Title:     dn.T("notify.delivery.dead.title", "channel", ch.Name),
			Body:      dn.T("notify.delivery.dead.body", "channel", ch.Name, "error", safeMsg),
			Audience:  dn.Audience{Kind: dn.Admins},
		})
	}
	return nil
}

// ProcessEscalations evaluates armed one-tier escalations whose escalate_at has
// elapsed. Escalations are cancelled if the signal resolved, was silenced, or
// is inhibited; otherwise they fire exactly once (never arms a second tier).
func (m *Module) ProcessEscalations(ctx context.Context) error {
	now := m.Env.Now().Unix()
	var due []dn.GroupRecord
	if err := m.Store.Read(ctx, func(tx Repo) error {
		var err error
		due, err = tx.ListDueEscalations(now, 50)
		return err
	}); err != nil {
		return err
	}
	for _, g := range due {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
			sig, ok, err := tx.GetSignal(g.SignalID)
			if err != nil {
				return err
			}
			if !ok || sig.State != dn.StateFiring {
				// Custom GroupBy groups may still have another firing signal after g.SignalID resolved.
				sig, ok, err = tx.FirstFiringSignalInGroup(g.GroupKey)
				if err != nil {
					return err
				}
				if !ok {
					return tx.CancelGroupEscalation(g.GroupKey, now)
				}
			}
			ps, sources, err := loadPolicySet(tx)
			if err != nil {
				return err
			}
			labels := signalLabels(sig)
			if _, silenced := ps.IsSilenced(labels, now); silenced {
				return tx.CancelGroupEscalation(g.GroupKey, now)
			}
			if _, _, inhibited := ps.IsInhibited(sig.Fingerprint, labels, sources); inhibited {
				return tx.CancelGroupEscalation(g.GroupKey, now)
			}
			fired, err := tx.MarkGroupEscalated(g.GroupKey, now)
			if err != nil || !fired {
				return err
			}
			for _, chID := range g.EscalateChannelIDs {
				ch, chOK, err := tx.GetChannel(chID)
				if err != nil {
					return err
				}
				if !chOK || !ch.Enabled {
					continue
				}
				if err := tx.EnqueueDelivery(dn.DeliveryRecord{
					ID:            m.newID(),
					ChannelID:     ch.ID,
					SignalID:      sig.ID,
					GroupKey:      g.GroupKey,
					State:         dn.DeliveryQueued,
					NextAttemptAt: now,
					CreatedAt:     now,
					UpdatedAt:     now,
				}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// ProcessRepeats re-enqueues outbound deliveries for unresolved groups whose
// repeat_interval_sec has elapsed since last_sent_at. Groups with no remaining
// firing signal are marked resolved; silenced or inhibited groups are skipped.
func (m *Module) ProcessRepeats(ctx context.Context) error {
	const (
		repeatPageSize        = 50
		maxRepeatPagesPerTick = 200
	)
	now := m.Env.Now().Unix()
	var (
		afterDueAt    int64
		afterGroupKey string
	)
	for page := 0; page < maxRepeatPagesPerTick; page++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var due []dn.GroupRecord
		if err := m.Store.Read(ctx, func(tx Repo) error {
			var err error
			due, err = tx.ListDueRepeats(now, afterDueAt, afterGroupKey, repeatPageSize)
			return err
		}); err != nil {
			return err
		}
		if len(due) == 0 {
			return nil
		}
		for _, g := range due {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err := m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
				var sig dn.SignalRecord
				var ok bool
				var err error
				if g.SignalID != "" {
					sig, ok, err = tx.GetSignal(g.SignalID)
					if err != nil {
						return err
					}
				}
				if !ok || sig.State != dn.StateFiring {
					sig, ok, err = tx.FirstFiringSignalInGroup(g.GroupKey)
					if err != nil {
						return err
					}
					if !ok {
						return tx.ResolveEmptyGroup(g.GroupKey, now)
					}
				}
				ps, sources, err := loadPolicySet(tx)
				if err != nil {
					return err
				}
				dec := ps.Evaluate(sig.Fingerprint, signalLabels(sig), sources, now)
				if dec.Silenced || dec.Inhibited {
					return nil
				}
				if dec.RepeatIntervalSec == 0 || len(dec.ChannelIDs) == 0 {
					return tx.UpdateGroupRepeatInterval(g.GroupKey, 0, now)
				}
				newInterval := int64(dec.RepeatIntervalSec)
				if newInterval != g.RepeatAfterAt {
					if err := tx.UpdateGroupRepeatInterval(g.GroupKey, newInterval, now); err != nil {
						return err
					}
					if now-g.LastSentAt < newInterval {
						return nil
					}
				}
				claimed, err := tx.ClaimGroupRepeat(g.GroupKey, g.LastSentAt, now)
				if err != nil || !claimed {
					return err
				}
				for _, chID := range dec.ChannelIDs {
					ch, chOK, err := tx.GetChannel(chID)
					if err != nil {
						return err
					}
					if !chOK || !ch.Enabled {
						continue
					}
					if err := tx.EnqueueDelivery(dn.DeliveryRecord{
						ID:            m.newID(),
						ChannelID:     ch.ID,
						SignalID:      sig.ID,
						GroupKey:      g.GroupKey,
						State:         dn.DeliveryQueued,
						NextAttemptAt: now,
						CreatedAt:     now,
						UpdatedAt:     now,
					}); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				return err
			}
		}
		if len(due) < repeatPageSize {
			return nil
		}
		last := due[len(due)-1]
		afterDueAt = last.LastSentAt + last.RepeatAfterAt
		afterGroupKey = last.GroupKey
	}
	return nil
}
