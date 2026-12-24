// Package secret is the control service's secret module. Secret metadata,
// versions and the services' bindings are business data in ctl.db
// (secrets, secret_versions, secret_bindings); a value exists only in the
// request that carries it: it goes to the host agent inline in one
// secret.version.seal step, which encrypts it with systemd-creds into the
// version's file (secretref.VersionPath under the host agent's service secrets
// directory) and never persists it. Version files are deleted with
// secret.version.remove. The records follow a plan only after it
// committed (pending change, control/app/machine).
//
// A version is in use while a binding's installed artifact delivers it
// (secret_bindings.delivered): prune deletes only retiring versions no
// binding delivers, and the host agent refuses to delete a file a unit
// drop-in still refers to.
package secret

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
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

// Machine reads what the host agent reports.
type Machine interface {
	Host(ctx context.Context) (api.StateHostResult, error)
}

// Plans sends a request's plan (control/app/machine.Planner).
type Plans interface {
	Change(c *module.Call, f module.Finisher, kind string, data []byte, subject string, revision int64, steps ...api.Step) (api.PlanStatus, error)
}

// Events publishes business events after a change committed.
type Events = module.EventPublisher

// Notifier notifies the admins (control/app/notify).
type Notifier = module.Notifier

// Redeliveries is the re-delivery loop of control/app/service: after a
// rotation committed its queued entries, Wake has the loop run them, each
// as its own request (never inside the rotation's). Until one succeeds the
// service keeps the old version, which then stays (prune keeps it) and
// reconcile reports the drop-in as stale.
type Redeliveries interface {
	Wake()
}

// Module is the secret module of the control plane.
type Module struct {
	Env       module.Env
	Store     port.UnitOfWork[Repo]
	Planner   Plans
	Machine   Machine
	Events    Events
	Notifier  Notifier
	Redeliver Redeliveries
}

// Name is the module name.
func (m *Module) Name() string { return "secret" }

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	auth, w := api.OpMeta{Mode: api.ModeAuthorized}, module.Write
	standard, critical := api.ConfirmStandard, api.ConfirmCritical
	return []module.OpDef{
		module.Typed(module.OpDef{Op: api.OpSecretSet, Meta: auth, Effect: w, Confirm: standard, Resource: resource}, m.set),
		module.Typed(module.OpDef{Op: api.OpSecretRotate, Meta: auth, Effect: w, Confirm: standard, Resource: resource}, m.rotate),
		module.Typed(module.OpDef{Op: api.OpSecretList, Meta: auth, Effect: module.Read, Resource: module.NoResource, ListFilter: secretItems()}, m.list),
		module.Typed(module.OpDef{Op: api.OpSecretShow, Meta: auth, Effect: module.Read, Resource: resource}, m.show),
		module.Typed(module.OpDef{Op: api.OpSecretDelete, Meta: auth, Effect: w, Confirm: critical, Resource: resource}, m.delete),
		module.Typed(module.OpDef{Op: api.OpSecretPrune, Meta: auth, Effect: w, Confirm: critical, Resource: resource}, m.prune),
	}
}

func resource(_ context.Context, _ module.Caller, params any) (module.Resource, error) {
	var name string
	switch p := params.(type) {
	case *api.SecretSetParams:
		name = p.Name
	case *api.NameParams:
		name = p.Name
	}
	return module.NamedResource(module.Secret, name), nil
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
				return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "secret", "name": fmt.Sprint(name)}, "secret %s does not exist", name)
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
		return fault.User(fault.Invalid, "err.detail.secret.secret_value_empty", nil, "the secret value is empty")
	}
	if len(v) > api.SecretMaxValue {
		return fault.User(fault.Invalid, "err.detail.secret.secret_value_exceeds_bytes", map[string]string{"exceeds": fmt.Sprint(api.SecretMaxValue)}, "the secret value exceeds %d bytes", api.SecretMaxValue)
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

func (m *Module) show(c module.TypedCall[api.NameParams]) (any, error) {
	meta, vs, bs, err := m.load(c.Ctx, c.Params.Name)
	if err != nil {
		return nil, err
	}
	return m.info(c.Ctx, meta, vs, bs)
}

func (m *Module) list(c module.TypedCall[api.Empty]) (any, error) {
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

func plural(n int, one string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %ss", n, one)
}

func secretItems() *module.ListFilter {
	return module.FieldItems(
		api.OpSecretShow,
		module.Secret,
		func(r api.SecretListResult) []api.SecretInfo { return r.Secrets },
		func(r api.SecretListResult, kept []api.SecretInfo) api.SecretListResult { r.Secrets = kept; return r },
		func(s api.SecretInfo) string { return s.Name },
	)
}
