package secret

import (
	"cmp"
	"errors"
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	dsecret "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/secret"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/secretref"
)

// set implements secret.set: a new secret with version 1.
func (m *Module) set(c module.TypedCall[api.SecretSetParams]) (any, error) {
	p := c.Params
	defer clear(p.Value)
	if err := secretref.ValidName(p.Name); err != nil {
		return nil, err
	}
	if err := checkValue(p.Value); err != nil {
		return nil, err
	}
	if err := dsecret.CheckNote(p.Note); err != nil {
		return nil, err
	}
	if _, _, _, err := m.load(c.Ctx, p.Name); err == nil {
		return nil, fault.User(fault.Conflict, "err.detail.secret.exists_use_secret_rotate", map[string]string{"secret": fmt.Sprint(p.Name)}, "secret %s exists; use secret rotate", p.Name)
	} else if !errors.Is(err, fault.NotFound) {
		return nil, err
	}
	now := m.Env.Now().Unix()
	step := seal(p.Name, 1, p.Value)
	defer clear(step.Payload)
	ch := change{Put: &port.SecretMeta{Name: p.Name, Current: 1, Note: p.Note, CreatedBy: c.Caller.User, CreatedAt: now},
		Versions: []port.SecretVersion{{Name: p.Name, Version: 1, State: port.SecretActive, CreatedAt: now}},
		Event:    api.EventSecretUpdated, Subject: p.Name, Data: "version 1"}
	st, err := m.commit(c.Call, ch, p.Name, step)
	if err != nil {
		return nil, err
	}
	return api.OpResult{OpID: st.OpID, Text: api.Result("result.secret.stored", "name", p.Name, "ref", fmt.Sprint(secretref.Ref{Name: p.Name}))}, nil
}

// rotate implements secret.rotate: version v+1 becomes current; the old
// versions are kept (retiring) until pruned. After the rotation committed
// the bound services are re-delivered the new version.
func (m *Module) rotate(c module.TypedCall[api.SecretSetParams]) (any, error) {
	p := c.Params
	defer clear(p.Value)
	if err := checkValue(p.Value); err != nil {
		return nil, err
	}
	if err := dsecret.CheckNote(p.Note); err != nil {
		return nil, err
	}
	meta, vs, binds, err := m.load(c.Ctx, p.Name)
	if err != nil {
		return nil, err
	}
	next := meta.Current + 1
	now := m.Env.Now().Unix()
	put := meta
	put.Current, put.RotatedAt = next, now
	if p.Note != "" {
		put.Note = p.Note
	}
	ch := change{Put: &put, Expect: meta.Revision, Event: api.EventSecretRotated, Subject: p.Name, Data: fmt.Sprintf("version %d → %d", meta.Current, next)}
	for _, v := range vs {
		if v.State == port.SecretActive {
			v.State = port.SecretRetiring
			ch.Versions = append(ch.Versions, v)
		}
	}
	ch.Versions = append(ch.Versions, port.SecretVersion{Name: p.Name, Version: next, State: port.SecretActive, CreatedAt: now})
	services := boundServices(binds)
	ch.Redeliver, ch.At = services, now
	step := seal(p.Name, next, p.Value)
	defer clear(step.Payload)
	st, err := m.commit(c.Call, ch, p.Name, step)
	if err != nil {
		return nil, err
	}
	if m.Notifier != nil {
		_ = m.Notifier.Emit(c.Ctx, dn.SignalFromDraft(dn.Draft{Topic: api.TopicSecretRotated, Severity: dn.Info, Subject: p.Name,
			Title:    dn.T(api.NotifyTitle(api.TopicSecretRotated), "name", p.Name, "version", fmt.Sprint(next)),
			Body:     dn.T(api.NotifyBody(api.TopicSecretRotated), "services", cmp.Or(strings.Join(services, ", "), "-")),
			Audience: dn.Audience{Kind: dn.Admins}}, ""))
	}
	m.Redeliver.Wake()
	return api.OpResult{OpID: st.OpID, Text: api.Result("result.secret.rotated", "name", p.Name, "version", fmt.Sprint(next), "n", fmt.Sprint(len(services)))}, nil
}

// delete implements secret.delete: refused while a service references
// the secret; every version file goes in the same plan.
func (m *Module) delete(c module.TypedCall[api.NameParams]) (any, error) {
	name := c.Params.Name
	meta, vs, binds, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	if len(binds) > 0 {
		return nil, fault.User(fault.Conflict, "err.detail.secret.secret_referenced_remove_credentials_first", map[string]string{"secret": fmt.Sprint(name), "value": fmt.Sprint(strings.Join(boundServices(binds), ", "))}, "secret %s is referenced by %s; remove the credentials first", name, strings.Join(boundServices(binds), ", "))
	}
	var steps []api.Step
	for _, v := range vs {
		if v.State != port.SecretRetired {
			steps = append(steps, remove(name, v.Version))
		}
	}
	st, err := m.commit(c.Call, change{Delete: name, Expect: meta.Revision, Event: api.EventSecretDeleted, Subject: name}, name, steps...)
	if err != nil {
		return nil, err
	}
	return api.OpResult{OpID: st.OpID, Text: api.Result("result.secret.deleted", "name", name)}, nil
}

// prune implements secret.prune: the retiring versions no binding
// delivers any more are deleted; a version still delivered (a failed
// re-delivery) is kept, and the prune is refused when it would delete
// nothing but such versions.
func (m *Module) prune(c module.TypedCall[api.NameParams]) (any, error) {
	name := c.Params.Name
	meta, vs, binds, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	inUse := map[int][]string{}
	for _, b := range binds {
		if b.Delivered > 0 {
			inUse[b.Delivered] = append(inUse[b.Delivered], b.Service+"/"+b.Credential)
		}
	}
	var gone []port.SecretVersion
	var kept []string
	for _, v := range vs {
		if v.State != port.SecretRetiring || v.Version == meta.Current {
			continue
		}
		if users := inUse[v.Version]; len(users) > 0 {
			kept = append(kept, fmt.Sprintf("version %d (still delivered to %s)", v.Version, strings.Join(users, ", ")))
			continue
		}
		v.State = port.SecretRetired
		gone = append(gone, v)
	}
	switch {
	case len(gone) == 0 && len(kept) > 0:
		return nil, fault.User(fault.Conflict, "err.detail.secret.secret_re_deliver_current_version_first", map[string]string{"secret": fmt.Sprint(name), "value": fmt.Sprint(strings.Join(kept, "; "))}, "secret %s: %s; re-deliver the current version first", name, strings.Join(kept, "; "))
	case len(gone) == 0:
		return api.OpResult{Text: api.Result("result.secret.no_retiring", "name", name)}, nil
	}
	steps := make([]api.Step, 0, len(gone))
	for _, v := range gone {
		steps = append(steps, remove(name, v.Version))
	}
	ch := change{Versions: gone, Event: api.EventSecretPruned, Subject: name, Data: plural(len(gone), "version")}
	st, err := m.commit(c.Call, ch, name, steps...)
	if err != nil {
		return nil, err
	}
	text := api.Result("result.secret.pruned", "name", name, "n", fmt.Sprint(len(gone)))
	if len(kept) > 0 {
		text = api.Result("result.secret.pruned_kept", "name", name, "n", fmt.Sprint(len(gone)), "kept", strings.Join(kept, "; "))
	}
	return api.OpResult{OpID: st.OpID, Text: text}, nil
}
