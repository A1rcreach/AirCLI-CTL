package secret

import (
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
func (m *Module) set(c *module.Call) (any, error) {
	p := c.Params.(*api.SecretSetParams)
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
		return nil, fault.New(fault.Conflict, "secret %s exists; use secret rotate", p.Name)
	} else if !errors.Is(err, fault.NotFound) {
		return nil, err
	}
	now := m.Env.Now().Unix()
	step := seal(p.Name, 1, p.Value)
	defer clear(step.Payload)
	ch := change{Put: &port.SecretMeta{Name: p.Name, Current: 1, Note: p.Note, CreatedBy: c.Caller.User, CreatedAt: now},
		Versions: []port.SecretVersion{{Name: p.Name, Version: 1, State: port.SecretActive, CreatedAt: now}},
		Event:    api.EventSecretSet, Subject: p.Name, Data: "version 1"}
	st, err := m.commit(c, ch, p.Name, step)
	if err != nil {
		return nil, err
	}
	return api.OpResult{OpID: st.OpID, Message: fmt.Sprintf("secret %s stored (version 1); reference it as %s", p.Name, secretref.Ref{Name: p.Name})}, nil
}

// rotate implements secret.rotate: version v+1 becomes current; the old
// versions are kept (retiring) until pruned. After the rotation committed
// the bound services are re-delivered the new version.
func (m *Module) rotate(c *module.Call) (any, error) {
	p := c.Params.(*api.SecretSetParams)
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
	st, err := m.commit(c, ch, p.Name, step)
	if err != nil {
		return nil, err
	}
	if m.Notifier != nil {
		_ = m.Notifier.Notify(c.Ctx, dn.Draft{Topic: "secret.rotated", Severity: dn.Info, Subject: p.Name,
			Title: fmt.Sprintf("secret %s rotated to version %d", p.Name, next), Body: "bound services: " + or(strings.Join(services, ", "), "(none)"),
			Audience: dn.Audience{Kind: dn.Admins}}, "")
	}
	msg := fmt.Sprintf("secret %s rotated to version %d; %s re-delivered; prune the old version with secret prune", p.Name, next, plural(len(services), "bound service"))
	if err := m.Redeliver.Redeliver(c.Ctx, p.Name); err != nil {
		msg = fmt.Sprintf("secret %s rotated to version %d, but re-delivering it failed (%v): the services keep the old version, which prune keeps until they run on the new one; the re-delivery is retried at every settle", p.Name, next, err)
	}
	return api.OpResult{OpID: st.OpID, Message: msg}, nil
}

// delete implements secret.delete: refused while a service references
// the secret; every version file goes in the same plan.
func (m *Module) delete(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	meta, vs, binds, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	if len(binds) > 0 {
		return nil, fault.New(fault.Conflict, "secret %s is referenced by %s; remove the credentials first", name, strings.Join(boundServices(binds), ", "))
	}
	var steps []api.Step
	for _, v := range vs {
		if v.State != port.SecretRetired {
			steps = append(steps, remove(name, v.Version))
		}
	}
	st, err := m.commit(c, change{Delete: name, Expect: meta.Revision, Event: api.EventSecretDeleted, Subject: name}, name, steps...)
	if err != nil {
		return nil, err
	}
	return api.OpResult{OpID: st.OpID, Message: "secret " + name + " deleted"}, nil
}

// prune implements secret.prune: the retiring versions no binding
// delivers any more are deleted; a version still delivered (a failed
// re-delivery) is kept, and the prune is refused when it would delete
// nothing but such versions.
func (m *Module) prune(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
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
		return nil, fault.New(fault.Conflict, "secret %s: %s; re-deliver the current version first", name, strings.Join(kept, "; "))
	case len(gone) == 0:
		return api.OpResult{Message: "secret " + name + " has no retiring version"}, nil
	}
	steps := make([]api.Step, 0, len(gone))
	for _, v := range gone {
		steps = append(steps, remove(name, v.Version))
	}
	ch := change{Versions: gone, Event: api.EventSecretPruned, Subject: name, Data: plural(len(gone), "version")}
	st, err := m.commit(c, ch, name, steps...)
	if err != nil {
		return nil, err
	}
	msg := fmt.Sprintf("secret %s: %s removed", name, plural(len(gone), "old version"))
	if len(kept) > 0 {
		msg += "; kept " + strings.Join(kept, "; ")
	}
	return api.OpResult{OpID: st.OpID, Message: msg}, nil
}
