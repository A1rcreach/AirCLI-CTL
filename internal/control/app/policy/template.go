package policy

import (
	"fmt"
	"cmp"
	"context"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Notifier stores a notification once per event key and ends the open
// notification of a dedupe key (control/app/notify).
type Notifier = module.ResolvableNotifier

// Events appends business events: inside the change's transaction
// (Append), announced once it committed (Published) (control/app/events).
type Events = module.EventAppender

// templateKey is the event and dedupe key of a template's notification.
func templateKey(digest string) string { return "access.template.member:" + digest }

// CheckTemplate runs at startup. A managed template of user the notice
// does not hold yet (an upgrade changed it) becomes a pending notice: the
// administrators are notified once (event and dedupe key
// access.template.member:<digest>, the ops a reset would add and drop) and
// access.template_changed is published. It never changes user's version in
// effect: adopting the template is an administrator's reset. The
// notification is stored before the notice, so a crash in between repeats
// it next start and the event key keeps it single. A notice already
// decided ends its notification again (idempotent: covers a crash between
// the decision and the end), and a pending one whose template user was
// reset to since is adopted.
func (m *Module) CheckTemplate(ctx context.Context) error {
	rules := policy.MemberTemplate()
	d := policy.Digest(rules)
	var n policy.TemplateNotice
	var cur policy.Version
	if err := m.Store.Read(ctx, func(tx Repo) error {
		var err error
		if n, err = tx.TemplateNotice(); err != nil {
			return err
		}
		r, err := tx.Role(policy.RoleMember)
		if err != nil {
			return err
		}
		cur, err = tx.Version(policy.RoleMember, r.Current)
		return err
	}); err != nil {
		return err
	}
	if n.Digest == d {
		if n.State == policy.TemplatePending && cur.Source == policy.SourceReset && cur.TemplateDigest == d {
			return m.decide(ctx, d, policy.TemplateAdopted, cur.CreatedBy)
		}
		if n.State != policy.TemplatePending {
			return m.Notifier.Resolve(ctx, templateKey(d))
		}
		return nil
	}
	added, dropped := diffOps(cur.Rules, rules)
	key := templateKey(d)
	body := dn.T(api.NotifyBody(api.EventAccessTemplateChanged), "role", policy.RoleMember, "version", strconv.FormatInt(cur.Version, 10),
		"added", cmp.Or(strings.Join(added, ", "), "-"), "dropped", cmp.Or(strings.Join(dropped, ", "), "-"), "digest", d)
	if err := m.Notifier.Notify(ctx, dn.Draft{Topic: api.EventAccessTemplateChanged, Severity: dn.Info, Subject: policy.RoleMember,
		Title: dn.T(api.NotifyTitle(api.EventAccessTemplateChanged), "role", policy.RoleMember), Body: body, Audience: dn.Audience{Kind: dn.Admins}, DedupeKey: key}, key); err != nil {
		return err
	}
	if err := m.Store.Write(ctx, func(tx Repo) error {
		if err := tx.PutTemplateNotice(policy.TemplateNotice{Digest: d, Version: cur.Version, Added: added, Dropped: dropped, State: policy.TemplatePending}); err != nil {
			return err
		}
		return m.changed(tx, d, policy.TemplatePending, "")
	}); err != nil {
		return err
	}
	m.Events.Published(api.EventAccessTemplateChanged)
	return nil
}

// decideTx moves the pending notice of digest to state inside tx and
// appends access.template_changed. A notice of another digest or already
// decided is a conflict.
func (m *Module) decideTx(tx Repo, digest, state, by string) error {
	n, err := tx.TemplateNotice()
	if err != nil {
		return err
	}
	if n.Digest != digest {
		return fault.User(fault.Conflict, "err.detail.access.the_managed_template_of_member_is_s_now", map[string]string{"value": fmt.Sprint(n.Digest), "value2": fmt.Sprint(digest)}, "the managed template of member is %s now, not %s: show it again", n.Digest, digest)
	}
	if n.State != policy.TemplatePending {
		return fault.User(fault.Conflict, "err.detail.access.managed_template_already", map[string]string{"template": fmt.Sprint(digest), "already": fmt.Sprint(n.State), "value": fmt.Sprint(n.DecidedBy)}, "the managed template %s is already %s (by %s)", digest, n.State, n.DecidedBy)
	}
	n.State, n.DecidedBy, n.DecidedAt = state, by, m.Env.Now().Unix()
	if err := tx.PutTemplateNotice(n); err != nil {
		return err
	}
	return m.changed(tx, digest, state, by)
}

// decide decides the notice in its own transaction, then ends its
// notification.
func (m *Module) decide(ctx context.Context, digest, state, by string) error {
	if err := m.Store.Write(ctx, func(tx Repo) error { return m.decideTx(tx, digest, state, by) }); err != nil {
		return err
	}
	m.decided(ctx, digest)
	return nil
}

// decided announces a committed decision and ends its notification. The
// notification is the inbox's, written after the decision committed (not
// the request's one transaction); a crash in between is ended again by
// the next start's CheckTemplate.
func (m *Module) decided(ctx context.Context, digest string) {
	m.Events.Published(api.EventAccessTemplateChanged)
	_ = m.Notifier.Resolve(port.Detached(ctx), templateKey(digest))
}

func (m *Module) changed(tx Repo, digest, state, by string) error {
	data, _ := json.Marshal(api.AccessTemplateChanged{Digest: digest, State: state, By: by})
	return m.Events.Append(tx, api.EventAccessTemplateChanged, policy.RoleMember, string(data))
}

func (m *Module) templateShow(c *module.Call) (any, error) {
	var res api.AccessTemplateResult
	err := m.Store.Read(c.Ctx, func(tx Repo) error {
		n, err := tx.TemplateNotice()
		if err != nil {
			return err
		}
		r, err := tx.Role(policy.RoleMember)
		res = api.AccessTemplateResult{Digest: n.Digest, Version: n.Version, CurrentVersion: r.Current, Added: append([]string{}, n.Added...),
			Dropped: append([]string{}, n.Dropped...), State: n.State, DecidedBy: n.DecidedBy, DecidedAt: n.DecidedAt}
		return err
	})
	return res, err
}

func (m *Module) templateDismiss(c *module.Call) (any, error) {
	p := c.Params.(*api.AccessTemplateDismissParams)
	if err := m.decide(c.Ctx, p.Digest, policy.TemplateDismissed, c.Caller.User); err != nil {
		return nil, err
	}
	return api.OpResult{Text: api.Result("result.policy.template_dismissed", "digest", p.Digest)}, nil
}

// adoptTx adopts a pending notice of the managed template inside the
// reset's transaction; adopted reports whether there was one.
func (m *Module) adoptTx(tx Repo, by string) (adopted bool, err error) {
	err = m.decideTx(tx, policy.Digest(policy.MemberTemplate()), policy.TemplateAdopted, by)
	if fault.KindOf(err) == fault.Conflict {
		return false, nil // no pending notice of this template: nothing to adopt
	}
	return err == nil, err
}
