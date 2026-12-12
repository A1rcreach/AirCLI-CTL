// Package secret is the CTL service's secret module. Secret metadata,
// versions and the services' bindings are business data in ctl.db
// (secrets, secret_versions, secret_bindings); a value exists only in the
// request that carries it: it goes to the daemon inline in one
// secret.version.seal step, which encrypts it with systemd-creds into the
// version's file (secretref.VersionPath under the daemon's state
// directory) and never persists it. Version files are deleted with
// secret.version.remove. The records follow a plan only after it
// committed (pending change, control/app/machine).
//
// A version is in use while a binding's installed artifact delivers it
// (secret_bindings.delivered): prune deletes only retiring versions no
// binding delivers, and the daemon refuses to delete a file a unit
// drop-in still refers to.
package secret

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/secretref"
)

// Kind is the kind of the module's pending changes.
const Kind = "secret"

// Repo is what the module persists: secrets, versions and the pending
// changes it finishes; it reads the bindings the service records keep.
type Repo interface {
	port.SecretRepo
	port.PendingRepo
}

// Machine reads what the daemon reports.
type Machine interface {
	Host(ctx context.Context) (api.StateHostResult, error)
}

// Plans sends a request's plan (control/app/machine.Planner).
type Plans interface {
	Change(c *module.Call, f module.Finisher, kind string, data []byte, subject string, revision int64, steps ...api.Step) (api.PlanStatus, error)
}

// Events publishes business events after a change committed.
type Events interface {
	Publish(ctx context.Context, kind, subject, data string)
}

// Notifier notifies the admins (control/app/notify).
type Notifier interface {
	Notify(ctx context.Context, d dn.Draft, eventKey string) error
}

// Redeliverer re-delivers a rotated secret to the installed services
// whose credentials reference it (control/app/service): one plan per
// service, after the rotation committed. A failed re-delivery leaves the
// service on the old version, which then stays (prune keeps it) and
// reconcile reports the drop-in as stale.
type Redeliverer interface {
	Redeliver(ctx context.Context, secret string) error
}

// Module is the secret module of the control plane.
type Module struct {
	Env       module.Env
	Store     port.UnitOfWork[Repo]
	Planner   Plans
	Machine   Machine
	Events    Events
	Notifier  Notifier
	Redeliver Redeliverer
}

// Name is the module name.
func (m *Module) Name() string { return "secret" }

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	admin, w := policy.AdminOnly, module.Write
	click, hold := module.ConfirmClick, module.ConfirmHold
	return []module.OpDef{
		{Op: api.OpSecretSet, Class: admin, Effect: w, Confirm: click, Resource: resource, Handler: m.set},
		{Op: api.OpSecretRotate, Class: admin, Effect: w, Confirm: click, Resource: resource, Handler: m.rotate},
		{Op: api.OpSecretList, Class: admin, Effect: module.Read, Resource: module.NoResource, Handler: m.list},
		{Op: api.OpSecretShow, Class: admin, Effect: module.Read, Resource: resource, Handler: m.show},
		{Op: api.OpSecretDelete, Class: admin, Effect: w, Confirm: hold, Resource: resource, Handler: m.delete},
		{Op: api.OpSecretPrune, Class: admin, Effect: w, Confirm: hold, Resource: resource, Handler: m.prune},
	}
}

func resource(_ context.Context, _ module.Caller, params any) (policy.Resource, error) {
	var name string
	switch p := params.(type) {
	case *api.SecretSetParams:
		name = p.Name
	case *api.NameParams:
		name = p.Name
	}
	return policy.Resource{Kind: policy.Secret, Name: name}, nil
}

// load reads a secret with its versions and bindings.
func (m *Module) load(ctx context.Context, name string) (port.SecretMeta, []port.SecretVersion, []port.SecretBinding, error) {
	if err := secretref.ValidName(name); err != nil {
		return port.SecretMeta{}, nil, nil, err
	}
	var meta port.SecretMeta
	var vs []port.SecretVersion
	var bs []port.SecretBinding
	err := m.Store.Read(ctx, func(tx Repo) error {
		var err error
		if meta, err = tx.GetSecret(name); err != nil {
			if errors.Is(err, fault.NotFound) {
				return fault.New(fault.NotFound, "secret %s does not exist", name)
			}
			return err
		}
		if vs, err = tx.ListVersions(name); err != nil {
			return err
		}
		bs, err = tx.Bindings(name)
		return err
	})
	return meta, vs, bs, err
}

func checkValue(v []byte) error {
	if len(v) == 0 {
		return fault.New(fault.Invalid, "the secret value is empty")
	}
	if len(v) > api.SecretMaxValue {
		return fault.New(fault.Invalid, "the secret value exceeds %d bytes", api.SecretMaxValue)
	}
	return nil
}

func boundServices(bs []port.SecretBinding) []string {
	seen := map[string]bool{}
	var out []string
	for _, b := range bs {
		if !seen[b.Service] {
			seen[b.Service] = true
			out = append(out, b.Service)
		}
	}
	sort.Strings(out)
	return out
}

func (m *Module) info(ctx context.Context, meta port.SecretMeta, vs []port.SecretVersion, bs []port.SecretBinding) (api.SecretInfo, error) {
	h, err := m.Machine.Host(ctx)
	if err != nil {
		return api.SecretInfo{}, err
	}
	in := api.SecretInfo{Name: meta.Name, Ref: secretref.Ref{Name: meta.Name}.String(), Current: meta.Current, Revision: meta.Revision,
		Note: meta.Note, CreatedBy: meta.CreatedBy, CreatedAt: meta.CreatedAt, RotatedAt: meta.RotatedAt,
		Versions: []api.SecretVersionInfo{}, Bindings: []string{}, KeyMode: h.KeyMode}
	for _, v := range vs {
		in.Versions = append(in.Versions, api.SecretVersionInfo{Version: v.Version, State: v.State, CreatedAt: v.CreatedAt})
	}
	for _, b := range bs {
		in.Bindings = append(in.Bindings, b.Service+"/"+b.Credential)
	}
	return in, nil
}

func (m *Module) show(c *module.Call) (any, error) {
	meta, vs, bs, err := m.load(c.Ctx, c.Params.(*api.NameParams).Name)
	if err != nil {
		return nil, err
	}
	return m.info(c.Ctx, meta, vs, bs)
}

func (m *Module) list(c *module.Call) (any, error) {
	type one struct {
		meta port.SecretMeta
		vs   []port.SecretVersion
		bs   []port.SecretBinding
	}
	var all []one
	err := m.Store.Read(c.Ctx, func(tx Repo) error {
		metas, err := tx.ListSecrets()
		if err != nil {
			return err
		}
		for _, meta := range metas {
			o := one{meta: meta}
			if o.vs, err = tx.ListVersions(meta.Name); err != nil {
				return err
			}
			if o.bs, err = tx.Bindings(meta.Name); err != nil {
				return err
			}
			all = append(all, o)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	res := api.SecretListResult{Secrets: []api.SecretInfo{}}
	for _, o := range all {
		in, err := m.info(c.Ctx, o.meta, o.vs, o.bs)
		if err != nil {
			return nil, err
		}
		res.Secrets = append(res.Secrets, in)
	}
	return res, nil
}

func or(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func plural(n int, one string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %ss", n, one)
}
