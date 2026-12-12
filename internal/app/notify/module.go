// Package notify is the inbox: other modules hand in drafts through
// module.Notifier; notifications are stored (deduplicated), delivered to the
// enabled channels, and read and marked by their audience through the
// notify.* operations. It imports no producer module.
package notify

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Retention is how long notifications are kept after their last update.
const Retention = 90 * 24 * time.Hour

// Contract declares the module to the composition root.
var Contract = module.Contract{
	Module:   "notify",
	Owns:     []string{"NotificationRepo"},
	Requires: []module.Name{"policy.admins"},
	Provides: []module.Name{"notify.notifier"},
	Emits:    []string{"notify"},
}

// InboxContract declares the read side: unread counts for whoami. It is
// a separate component so identity (which notify needs for the admins
// audience) can show them without a cycle.
var InboxContract = module.Contract{
	Module:   "notify.inbox",
	Provides: []module.Name{"notify.inbox"},
}

// Repo is what the module persists: notifications, reads, deliveries.
type Repo = port.NotificationRepo

// Admins lists the admin users (audience "admins").
type Admins interface {
	Admins(ctx context.Context) ([]string, error)
}

// Groups resolves a group's members (audience "group:<name>").
type Groups interface {
	Group(name string) (account.Group, error)
}

// Module is the notify use-case module.
type Module struct {
	Env      module.Env
	Store    port.UnitOfWork[Repo]
	Admins   Admins
	Groups   Groups
	Channels []port.NotifyChannel
	Log      *slog.Logger
}

var _ module.Notifier = (*Module)(nil)

// Inbox is the read side of the module.
type Inbox struct{ Store port.Reader[Repo] }

// Ops is the module's operation table: everyone reads and marks their own
// inbox (marks are Local: they touch only notification_reads).
func (m *Module) Ops() []module.OpDef {
	self := func(_ context.Context, s access.Subject, _ any) (access.Resource, error) {
		return access.Resource{Kind: access.Notification, Name: s.Name(), Owner: s.Name()}, nil
	}
	return []module.OpDef{
		{Op: api.OpNotifyList, Class: access.PublicRead, Effect: module.Read, Resource: self, Handler: m.list},
		{Op: api.OpNotifyCount, Class: access.PublicRead, Effect: module.Read, Resource: self, Handler: m.count},
		{Op: api.OpNotifyRead, Class: access.SelfOrAdmin, Effect: module.Local, Confirm: module.ConfirmClick, Resource: self, Handler: m.mark(true)},
		{Op: api.OpNotifyUnread, Class: access.SelfOrAdmin, Effect: module.Local, Confirm: module.ConfirmClick, Resource: self, Handler: m.mark(false)},
		{Op: api.OpNotifyReadAll, Class: access.SelfOrAdmin, Effect: module.Local, Confirm: module.ConfirmClick, Resource: self, Handler: m.markAll},
	}
}

func (m *Module) log() *slog.Logger {
	if m.Log == nil {
		return slog.Default()
	}
	return m.Log
}

// Notify stores a draft and delivers new notifications to the channels.
// It never fails the producer: problems are logged and recorded as events.
func (m *Module) Notify(ctx context.Context, d dn.Draft) {
	if err := d.Validate(); err != nil {
		m.log().Error("notification refused", "topic", d.Topic, "err", err)
		m.Env.Events.Publish(ctx, "notify.refused", d.Topic, err.Error())
		return
	}
	now := m.Env.Now().Unix()
	var n dn.Notification
	var fresh bool
	err := m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
		var err error
		n, fresh, err = tx.UpsertNotification(dn.Notification{Draft: d, CreatedAt: now, LastAt: now})
		return err
	})
	if err != nil {
		m.log().Error("notification not stored", "topic", d.Topic, "err", err)
		return
	}
	if !fresh || len(m.Channels) == 0 {
		return
	}
	to := m.recipients(ctx, d.Audience)
	for _, ch := range m.Channels {
		state, msg := "delivered", ""
		if err := ch.Deliver(ctx, n, to); err != nil {
			state, msg = "failed", err.Error()
			m.Env.Events.Publish(ctx, "notify.delivery_failed", ch.ID(), msg)
		}
		_ = m.Store.Write(context.WithoutCancel(ctx), func(tx Repo) error {
			return tx.RecordDelivery(n.ID, ch.ID(), state, msg, now)
		})
	}
}

// recipients expands an audience to users.
func (m *Module) recipients(ctx context.Context, a dn.Audience) []port.Recipient {
	var users []string
	switch a.Kind {
	case dn.User:
		users = []string{a.Value}
	case dn.Group:
		if g, err := m.Groups.Group(a.Value); err == nil {
			users = g.Members
		}
	case dn.Admins:
		users, _ = m.Admins.Admins(ctx)
	}
	slices.Sort(users)
	users = slices.Compact(users)
	out := make([]port.Recipient, 0, len(users))
	for _, u := range users {
		out = append(out, port.Recipient{User: u})
	}
	return out
}

func reader(c *module.Call) port.NotifyReader {
	return port.NotifyReader{User: c.Subject.Name(), Groups: c.Subject.Groups, Admin: c.Grant.Full()}
}

// Unread counts the subject's unread notifications (for whoami).
func (in *Inbox) Unread(ctx context.Context, s access.Subject, admin bool) int64 {
	var unread int64
	_ = in.Store.Read(ctx, func(tx Repo) error {
		var err error
		_, unread, err = tx.CountNotifications(port.NotifyReader{User: s.Name(), Groups: s.Groups, Admin: admin})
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
		return nil, fault.New(fault.Invalid, "limit must be 1..200")
	}
	if f.Severity != "" && f.Severity != string(dn.Info) && f.Severity != string(dn.Warn) && f.Severity != string(dn.Error) {
		return nil, fault.New(fault.Invalid, "severity must be info, warn or error")
	}
	if len(f.Topic) > 64 || strings.ContainsAny(f.Topic, " \t\n") {
		return nil, fault.New(fault.Invalid, "bad topic")
	}
	res := api.NotifyListResult{Notifications: []api.NotificationInfo{}}
	err := m.Store.Read(c.Ctx, func(tx Repo) error {
		vs, err := tx.ListNotifications(reader(c), f)
		for _, v := range vs {
			res.Notifications = append(res.Notifications, api.NotificationInfo{ID: v.ID, Topic: v.Topic, Severity: string(v.Severity),
				Subject: v.Subject, Title: v.Title, Body: v.Body, Audience: audience(v.Audience), Count: v.Count,
				CreatedAt: v.CreatedAt, LastAt: v.LastAt, Read: v.Read, ReadAt: v.ReadAt})
		}
		return err
	})
	return res, err
}

func (m *Module) count(c *module.Call) (any, error) {
	var res api.NotifyCountResult
	err := m.Store.Read(c.Ctx, func(tx Repo) error {
		var err error
		res.Total, res.Unread, err = tx.CountNotifications(reader(c))
		return err
	})
	return res, err
}

func (m *Module) mark(read bool) module.Handler {
	return func(c *module.Call) (any, error) {
		p := c.Params.(*api.NotifyIDsParams)
		if len(p.IDs) == 0 || len(p.IDs) > 500 {
			return nil, fault.New(fault.Invalid, "give 1..500 notification ids")
		}
		var res api.NotifyMarkResult
		err := m.Store.Write(c.Ctx, func(tx Repo) error {
			var err error
			if read {
				res.Changed, err = tx.MarkRead(reader(c), p.IDs, m.Env.Now().Unix())
			} else {
				res.Changed, err = tx.MarkUnread(reader(c), p.IDs)
			}
			return err
		})
		return res, err
	}
}

func (m *Module) markAll(c *module.Call) (any, error) {
	var res api.NotifyMarkResult
	err := m.Store.Write(c.Ctx, func(tx Repo) error {
		var err error
		res.Changed, err = tx.MarkAllRead(reader(c), m.Env.Now().Unix())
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

// Run prunes once a day until ctx ends.
func (m *Module) Run(ctx context.Context) {
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		if err := m.Prune(ctx); err != nil && ctx.Err() == nil {
			m.log().Error("notification prune", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
