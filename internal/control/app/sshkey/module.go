// Package sshkey is the control service's SSH key module: the keys of login
// users. Which keys were added through airctl (name, status) is business
// data in ctl.db (sshkeys); authorized_keys itself is machine state the
// host agent reads (state.authkeys) and changes (ssh.keys.* intents) with the
// user's identity. Every change is one plan; its record follows only after
// the plan committed (pending change, control/app/machine). External keys
// (no record) are read-only, and the last active key is never disabled or
// revoked.
package sshkey

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/authkeys"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	acct "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Kind is the kind of the module's pending changes.
const Kind = "sshkey"

// Repo is what the module persists: key records and the pending changes
// it finishes.
type Repo interface {
	port.SSHKeyRepo
	port.PendingRepo
}

// Machine reads what the host agent reports.
type Machine interface {
	Accounts(ctx context.Context) (api.StateAccountsResult, error)
	AuthKeys(ctx context.Context, user string) (api.StateAuthKeysResult, error)
	Host(ctx context.Context) (api.StateHostResult, error)
}

// Plans sends a request's plan (control/app/machine.Planner).
type Plans interface {
	Change(c *module.Call, f module.Finisher, kind string, data []byte, subject string, revision int64, steps ...api.Step) (api.PlanStatus, error)
}

// Events publishes business events after a change committed.
type Events = module.EventPublisher

// Module is the key module of the control plane.
type Module struct {
	Env     module.Env
	Store   port.UnitOfWork[Repo]
	Planner Plans
	Machine Machine
	Events  Events
}

// Name is the module name.
func (m *Module) Name() string { return "sshkey" }

// Ops is the module's operation table. Every sshkey operation is
// admin-only and must name the user.
func (m *Module) Ops() []module.OpDef {
	auth := api.OpMeta{Mode: api.ModeAuthorized, ExplicitOnly: true}
	w := module.Write
	standard, critical := api.ConfirmStandard, api.ConfirmCritical
	return []module.OpDef{
		module.Typed(module.OpDef{Op: api.OpSSHKeyList, Meta: auth, Effect: module.Read, Resource: owner}, m.list),
		module.Typed(module.OpDef{Op: api.OpSSHKeyAdd, Meta: auth, Effect: w, Confirm: standard, Resource: owner}, m.add),
		module.Typed(module.OpDef{Op: api.OpSSHKeyDisable, Meta: auth, Effect: w, Confirm: standard, Resource: owner}, m.toggle(api.OpSSHKeyDisable)),
		module.Typed(module.OpDef{Op: api.OpSSHKeyEnable, Meta: auth, Effect: w, Confirm: standard, Resource: owner}, m.toggle(api.OpSSHKeyEnable)),
		module.Typed(module.OpDef{Op: api.OpSSHKeyRevoke, Meta: auth, Effect: w, Confirm: critical, Resource: owner}, m.toggle(api.OpSSHKeyRevoke)),
		module.Typed(module.OpDef{Op: api.OpSSHKeyRotate, Meta: auth, Effect: w, Confirm: standard, Resource: owner}, m.rotate),
		module.Typed(module.OpDef{Op: api.OpSSHKeyGenerate, Meta: auth, Effect: w, Confirm: standard, Resource: owner}, m.generate),
		module.Typed(module.OpDef{Op: api.OpSSHKeyPrune, Meta: auth, Effect: w, Confirm: standard, Resource: owner}, m.cleanup),
	}
}

func owner(_ context.Context, _ module.Caller, params any) (module.Resource, error) {
	var name string
	switch p := params.(type) {
	case *api.SSHKeyListParams:
		name = p.User
	case *api.SSHKeyAddParams:
		name = p.User
	case *api.SSHKeyRefParams:
		name = p.User
	case *api.SSHKeyRotateParams:
		name = p.User
	case *api.SSHKeyGenerateParams:
		name = p.User
	case *api.UserParams:
		name = p.User
	}
	return module.NamedResource(module.SSHKey, name), nil
}

// target checks CanKeys of the named user.
func (m *Module) target(ctx context.Context, name string) error {
	if name == "" {
		return fault.User(fault.Invalid, "err.detail.host.bound_host_account_name_user", map[string]string{"name": ""}, "name the user")
	}
	if err := validate.UserName(name, "user"); err != nil {
		return err
	}
	acc, err := m.Machine.Accounts(ctx)
	if err != nil {
		return err
	}
	h, err := m.Machine.Host(ctx)
	if err != nil {
		return err
	}
	users, _ := module.MapAccounts(acc)
	lay := acct.Layout{OpsUser: h.OpsUser, OpsGroup: h.OpsGroup}
	for _, u := range users {
		if u.Name != name {
			continue
		}
		view := acct.ViewUser(u, acct.Origin{}, lay)
		if !view.CanKeys {
			if view.KeysDeny == acct.DenyNoHome {
				return fault.User(fault.SafetyCheck, "err.detail.host.user_has_no_absolute_home_directory", map[string]string{"user": fmt.Sprint(name)}, "user %s has no absolute home directory", name)
			}
			if view.Deny == acct.DenyReserved || view.Deny == acct.DenyOps {
				return fault.User(fault.Denied, "err.detail.host.keys_managed_aircreach", map[string]string{"value": fmt.Sprint(name)}, "keys of %s are not managed by AirCreach", name)
			}
			return fault.User(fault.Denied, "err.detail.host.keys_system_account_managed_aircreach", map[string]string{"account": fmt.Sprint(name)}, "keys of system account %s are not managed by AirCreach", name)
		}
		return nil
	}
	return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "user", "name": fmt.Sprint(name)}, "user %s does not exist", name)
}

// live is a user's authorized_keys as the host agent read it.
type live struct {
	api.StateAuthKeysResult
}

func (l live) has(fp string) bool {
	for _, e := range l.Entries {
		if e.Fingerprint == fp {
			return true
		}
	}
	return false
}

func (l live) active() []string {
	var out []string
	for _, e := range l.Entries {
		if !e.Disabled {
			out = append(out, e.Fingerprint)
		}
	}
	return out
}

func (l live) isActive(fp string) bool {
	for _, e := range l.Entries {
		if e.Fingerprint == fp && !e.Disabled {
			return true
		}
	}
	return false
}

func (m *Module) live(ctx context.Context, user string) (live, error) {
	res, err := m.Machine.AuthKeys(ctx, user)
	return live{res}, err
}

func (m *Module) records(ctx context.Context, user string) (map[string]port.SSHKey, error) {
	out := map[string]port.SSHKey{}
	err := m.Store.Read(ctx, func(tx Repo) error {
		ks, err := tx.ListKeys(user)
		for _, k := range ks {
			out[k.Fingerprint] = k
		}
		return err
	})
	return out, err
}

// Describe lists a user's keys: the authorized_keys entries joined with
// airctl's records (control/app/account's host_user.show uses it too).
func (m *Module) Describe(ctx context.Context, user string) ([]api.SSHKeyInfo, error) {
	l, err := m.live(ctx, user)
	if err != nil {
		return nil, err
	}
	recs, err := m.records(ctx, user)
	if err != nil {
		return nil, err
	}
	out := []api.SSHKeyInfo{}
	seen := map[string]bool{}
	for _, e := range l.Entries {
		seen[e.Fingerprint] = true
		ki := api.SSHKeyInfo{Fingerprint: e.Fingerprint, Type: e.Type, Comment: e.Comment, Live: !e.Disabled, Status: "external"}
		if r, ok := recs[e.Fingerprint]; ok {
			ki.Name, ki.Status, ki.Managed = r.Name, r.Status, true
		} else if e.Disabled {
			ki.Status = port.KeyDisabled
		}
		out = append(out, ki)
	}
	var gone []api.SSHKeyInfo
	for fp, r := range recs {
		if !seen[fp] {
			k, _ := authkeys.Parse(r.PublicKey)
			gone = append(gone, api.SSHKeyInfo{Fingerprint: fp, Type: k.Type, Comment: k.Comment, Name: r.Name, Status: r.Status, Managed: true})
		}
	}
	sort.Slice(gone, func(i, j int) bool { return gone[i].Fingerprint < gone[j].Fingerprint })
	out = append(out, gone...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Live && !out[j].Live })
	return out, nil
}

func (m *Module) list(c module.TypedCall[api.SSHKeyListParams]) (any, error) {
	name := c.Params.User
	if name == "" {
		return nil, fault.User(fault.Invalid, "err.detail.host.bound_host_account_name_user", map[string]string{"name": fmt.Sprint(c.Caller.User)}, "%s: name the user", c.Caller.User)
	}
	if err := m.target(c.Ctx, name); err != nil {
		return nil, err
	}
	return m.Describe(c.Ctx, name)
}

// managedKey is the record of a key added through airctl.
func (m *Module) managedKey(ctx context.Context, user, fp string) (port.SSHKey, error) {
	if err := validate.Fingerprint(fp); err != nil {
		return port.SSHKey{}, err
	}
	var k port.SSHKey
	err := m.Store.Read(ctx, func(tx Repo) error { var err error; k, err = tx.GetKey(user, fp); return err })
	if errors.Is(err, fault.NotFound) {
		return k, fault.User(fault.Denied, "err.detail.host.key_added_through_aircreach_external_keys", map[string]string{"key": fmt.Sprint(fp), "value": fmt.Sprint(user)}, "key %s of %s was not added through AirCreach (external keys are read-only)", fp, user)
	}
	return k, err
}
