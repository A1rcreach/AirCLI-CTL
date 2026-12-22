// Package notify is the inbox: other modules hand in drafts through
// module.Notifier; notifications are stored (deduplicated), delivered to the
// enabled channels, and read and marked by their audience through the
// notify.* operations. It imports no producer module.
package notify

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/periodic"
	"github.com/A1rcreach/air-kit/go/authz/schema"
)

// Retention is how long notifications are kept after their last update.
const Retention = 90 * 24 * time.Hour

const (
	deliveryRetryDelay = 30 * time.Second
	deliveryLease      = 2 * time.Minute
	deliveryBatch      = 100
)

// Repo is what the module persists: notifications, reads, deliveries.
type Repo = port.NotificationRepo

// Members lists the accounts holding a role (audiences "admins" and
// "role:<name>"; app/identity).
type Members interface {
	Members(ctx context.Context, role string) ([]string, error)
}

// Module is the notify use-case module.
type Module struct {
	Env      module.Env
	Store    port.UnitOfWork[Repo]
	Members  Members
	Summary  func(ctx context.Context, caller module.Caller) (roles []string, admin bool, err error)
	Channels []port.NotifyChannel
	Log      *slog.Logger
	// inflight stops this process from reclaiming its own in-flight delivery
	// when a lease expires mid-send. Crash recovery still uses the lease.
	inflight sync.Map
}

// Inbox is the read side of the module.
type Inbox struct{ Store port.UnitOfWork[Repo] }

// Ops is the module's operation table: everyone reads and marks their own
// inbox (marks are Local: they touch only notification_reads).
// Name is the module name.
func (m *Module) Name() string { return "notify" }

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	self := func(_ context.Context, s module.Caller, _ any) (module.Resource, error) {
		return module.OwnedResource(module.Notification, s.User, s.User), nil
	}
	selfMeta := schema.ActionMeta{Mode: schema.ModeSelf}
	ownMeta := schema.ActionMeta{Mode: schema.ModeAuthorized, AllowedRelations: []string{"owner"}}
	return []module.OpDef{
		{Op: api.OpNotifyList, Meta: selfMeta, Effect: module.Read, Resource: self, Handler: m.list},
		{Op: api.OpNotifyCount, Meta: selfMeta, Effect: module.Read, Resource: self, Handler: m.count},
		{Op: api.OpNotifyRead, Meta: ownMeta, Effect: module.SelfService, Resource: self, Handler: m.mark(true)},
		{Op: api.OpNotifyUnread, Meta: ownMeta, Effect: module.SelfService, Resource: self, Handler: m.mark(false)},
		{Op: api.OpNotifyReadAll, Meta: ownMeta, Effect: module.SelfService, Resource: self, Handler: m.markAll},
	}
}

func (m *Module) log() *slog.Logger {
	if m.Log == nil {
		return slog.Default()
	}
	return m.Log
}

// ValidateChannels checks the channel identities used by the durable queue.
func (m *Module) ValidateChannels() error {
	seen := map[string]bool{}
	for _, ch := range m.Channels {
		if ch == nil || ch.ID() == "" {
			return errors.New("notification channel has no ID")
		}
		if seen[ch.ID()] {
			return fmt.Errorf("notification channel %q is configured twice", ch.ID())
		}
		seen[ch.ID()] = true
	}
	if len(m.Channels) > 0 && m.Members == nil {
		return errors.New("notification channels require an audience member directory")
	}
	return nil
}

// Notify stores a draft and delivers new notifications to the channels.
// It never fails the producer: problems are logged and recorded as events.
// Notify stores a draft; with an event key it is stored once per key (a
// repeated event changes nothing and delivers nothing). A draft that fails
// validation is logged and dropped; a store failure is returned so the
// caller can retry.
// Resolve ends the open notification of a dedupe key: it leaves every
// list and unread count. Ending one already ended (or none) is no error.
func (m *Module) Resolve(ctx context.Context, dedupeKey string) error {
	now := m.Env.Now().Unix()
	return m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
		_, err := tx.ResolveNotifications(dedupeKey, now)
		return err
	})
}

func (m *Module) Notify(ctx context.Context, d dn.Draft, eventKey string) error {
	return m.storeAndDeliver(ctx, d, eventKey, false)
}

// Remind re-fires an existing dedupe key (Alertmanager-style repeat): bumps
// count/last_at, clears reads, and re-queues channel deliveries. Idempotent
// under eventKey like Notify. A brand-new key behaves like Notify.
func (m *Module) Remind(ctx context.Context, d dn.Draft, eventKey string) error {
	return m.storeAndDeliver(ctx, d, eventKey, true)
}

func (m *Module) storeAndDeliver(ctx context.Context, d dn.Draft, eventKey string, remind bool) error {
	if err := d.Validate(); err != nil {
		m.log().Error("notification refused", "topic", d.Topic, "err", err)
		return nil
	}
	now := m.Env.Now().Unix()
	var n dn.Notification
	var status port.NotifyUpsert
	err := m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
		var err error
		n, status, err = tx.UpsertNotification(dn.Notification{Draft: d, CreatedAt: now, LastAt: now, EventKey: eventKey})
		if err != nil || status == port.NotifyReplay {
			return err
		}
		if status == port.NotifyInserted || remind {
			for _, ch := range m.Channels {
				if err := tx.RecordDelivery(n.ID, ch.ID(), "queued", "", now); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		m.log().Error("notification not stored", "topic", d.Topic, "err", err)
		return err
	}
	if status == port.NotifyReplay || len(m.Channels) == 0 {
		return nil
	}
	if status != port.NotifyInserted && !remind {
		return nil
	}
	for _, ch := range m.Channels {
		if err := m.deliver(ctx, port.NotificationDelivery{Notification: n, Channel: ch.ID()}); err != nil {
			m.log().Error("notification delivery state not recorded", "channel", ch.ID(), "notification", n.ID, "err", err)
		}
	}
	return nil
}

func deliveryKey(id int64, channel string) string {
	return fmt.Sprintf("%d:%s", id, channel)
}

func (m *Module) channel(id string) port.NotifyChannel {
	for _, configured := range m.Channels {
		if configured != nil && configured.ID() == id {
			return configured
		}
	}
	return nil
}

func (m *Module) deliver(ctx context.Context, item port.NotificationDelivery) error {
	key := deliveryKey(item.Notification.ID, item.Channel)
	if _, loaded := m.inflight.LoadOrStore(key, struct{}{}); loaded {
		return nil
	}
	defer m.inflight.Delete(key)

	ch := m.channel(item.Channel)
	if ch == nil {
		// Leave (or restore) queued so a process that has the adapter can take it.
		return m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
			return tx.RecordDelivery(item.Notification.ID, item.Channel, "queued", "channel not configured", m.Env.Now().Unix())
		})
	}

	now := m.Env.Now().Unix()
	var claimed bool
	if err := m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
		var err error
		claimed, err = tx.ClaimNotificationDelivery(item.Notification.ID, item.Channel, now, now-int64(deliveryLease.Seconds()))
		return err
	}); err != nil {
		return err
	}
	if !claimed {
		return nil
	}
	to, err := m.recipients(ctx, item.Notification.Audience)
	if err == nil {
		err = ch.Deliver(ctx, item.Notification, to, fmt.Sprintf("notification:%d:%s", item.Notification.ID, item.Channel))
	}
	state, message := "delivered", ""
	if err != nil {
		state, message = "failed", dn.SafeError(err.Error())
		m.log().Error("notification delivery failed", "channel", item.Channel, "notification", item.Notification.ID, "err", message)
	}
	return m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
		return tx.RecordDelivery(item.Notification.ID, item.Channel, state, message, m.Env.Now().Unix())
	})
}

// RetryDeliveries resumes channel deliveries committed with their notification.
func (m *Module) RetryDeliveries(ctx context.Context) error {
	for {
		now := m.Env.Now().Unix()
		var pending []port.NotificationDelivery
		err := m.Store.Read(ctx, func(tx Repo) error {
			var err error
			pending, err = tx.ListNotificationDeliveries(now-int64(deliveryRetryDelay.Seconds()), now-int64(deliveryLease.Seconds()), deliveryBatch)
			return err
		})
		if err != nil {
			return err
		}
		if len(pending) == 0 {
			return nil
		}
		for _, item := range pending {
			if err := m.deliver(ctx, item); err != nil {
				return err
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

// recipients expands an audience to users.
func (m *Module) recipients(ctx context.Context, a dn.Audience) ([]port.Recipient, error) {
	var users []string
	switch a.Kind {
	case dn.Account:
		users = []string{a.Value}
	case dn.Role:
		if m.Members == nil {
			return nil, errors.New("notification member directory is unavailable")
		}
		var err error
		users, err = m.Members.Members(ctx, a.Value)
		if err != nil {
			return nil, err
		}
	case dn.Admins:
		if m.Members == nil {
			return nil, errors.New("notification member directory is unavailable")
		}
		var err error
		users, err = m.Members.Members(ctx, port.RoleAdmin)
		if err != nil {
			return nil, err
		}
	}
	slices.Sort(users)
	users = slices.Compact(users)
	out := make([]port.Recipient, 0, len(users))
	for _, u := range users {
		out = append(out, port.Recipient{User: u})
	}
	return out, nil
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

func (m *Module) list(c *module.Call) (any, error) {
	p := c.Params.(*api.NotifyListParams)
	f := port.NotifyFilter{UnreadOnly: p.UnreadOnly, Topic: p.Topic, Severity: p.Severity, BeforeID: p.BeforeID, Limit: p.Limit}
	switch {
	case f.Limit == 0:
		f.Limit = 50
	case f.Limit < 0 || f.Limit > 200:
		return nil, fault.User(fault.Invalid, "err.detail.notify.limit_must_be_1_200", nil, "limit must be 1..200")
	}
	if f.Severity != "" && f.Severity != string(dn.Info) && f.Severity != string(dn.Warn) && f.Severity != string(dn.Error) {
		return nil, fault.User(fault.Invalid, "err.detail.notify.severity_info_warning_error", nil, "severity must be info, warning or error")
	}
	if len(f.Topic) > 64 || strings.ContainsAny(f.Topic, " \t\n") {
		return nil, fault.User(fault.Invalid, "err.detail.notify.bad_topic", nil, "bad topic")
	}
	res := api.NotifyListResult{Notifications: []api.NotificationInfo{}}
	r := m.reader(c)
	err := m.Store.Read(c.Ctx, func(tx Repo) error {
		vs, err := tx.ListNotifications(r, f)
		for _, v := range vs {
			res.Notifications = append(res.Notifications, api.NotificationInfo{ID: v.ID, Topic: v.Topic, Severity: string(v.Severity),
				Subject: v.Subject, Title: api.Text(v.Title), Body: api.Text(v.Body), Audience: audience(v.Audience), Count: v.Count,
				CreatedAt: v.CreatedAt, LastAt: v.LastAt, Read: v.Read, ReadAt: v.ReadAt})
		}
		return err
	})
	return res, err
}

func (m *Module) count(c *module.Call) (any, error) {
	var res api.NotifyCountResult
	r := m.reader(c)
	err := m.Store.Read(c.Ctx, func(tx Repo) error {
		var err error
		res.Total, res.Unread, err = tx.CountNotifications(r)
		return err
	})
	return res, err
}

func (m *Module) mark(read bool) module.Handler {
	return func(c *module.Call) (any, error) {
		p := c.Params.(*api.NotifyIDsParams)
		if len(p.IDs) == 0 || len(p.IDs) > 500 {
			return nil, fault.User(fault.Invalid, "err.detail.notify.give_1_500_notification_ids", nil, "give 1..500 notification ids")
		}
		var res api.NotifyMarkResult
		r := m.reader(c)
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

func (m *Module) markAll(c *module.Call) (any, error) {
	var res api.NotifyMarkResult
	r := m.reader(c)
	err := m.Store.Write(c.Ctx, func(tx Repo) error {
		var err error
		res.Changed, err = tx.MarkAllRead(r, m.Env.Now().Unix())
		return err
	})
	return res, err
}

// Prune drops notifications past the retention.
func (m *Module) Prune(ctx context.Context) error {
	return m.Store.Write(ctx, func(tx Repo) error {
		_, err := tx.PruneNotifications(m.Env.Now().Add(-Retention).Unix())
		return err
	})
}

// Run retries durable channel deliveries and prunes once a day until ctx ends.
func (m *Module) Run(ctx context.Context) {
	go periodic.Run(ctx, deliveryRetryDelay, func(ctx context.Context) {
		if err := m.RetryDeliveries(ctx); err != nil && ctx.Err() == nil {
			m.log().Error("notification delivery retry", "err", err)
		}
	})
	periodic.Run(ctx, 24*time.Hour, func(ctx context.Context) {
		if err := m.Prune(ctx); err != nil && ctx.Err() == nil {
			m.log().Error("notification prune", "err", err)
		}
	})
}
