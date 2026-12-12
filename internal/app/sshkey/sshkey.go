// Package sshkey implements SSH key management. Every authorized_keys read or
// write happens in a child running as the key owner (no root writes into
// home directories), and every change is checked to differ from the live
// file by exactly the declared keys (C5).
package sshkey

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	acct "github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/sshkey"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Contract declares the module to the composition root. Host users are
// managed by the CTL service; the key records of a deleted user are
// dropped by the startup sweep (forgetDeleted) until keys move to the
// CTL service too.
var Contract = module.Contract{
	Module: "sshkey",
	Owns:   []string{"SSHKeyRepo"},
	Emits:  []string{"sshkey"},
}

// Repo is what the module persists: key records.
type Repo = port.SSHKeyRepo

// Module is the key use-case module.
type Module struct {
	Env       module.Env
	Store     port.UnitOfWork[Repo]
	Journal   journal.Scope[Repo]
	Directory port.Directory
	Dropped   port.Dropped
	Files     port.Files
	KeyGen    port.KeyGen
}

// Ops is the module's operation table. Key operations are about the keys
// of one user: the resource owner is that user (the caller when the
// request names nobody). Key file edits roll back to the saved file;
// cleanup (deleting staged private keys) is verified.
func (m *Module) Ops() []module.OpDef {
	owner := func(_ context.Context, subj access.Subject, params any) (access.Resource, error) {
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
		if name == "" {
			name = subj.Host
		}
		return access.Resource{Kind: access.SSHKey, Name: name, HostOwner: name}, nil
	}
	self, admin, j := access.SelfOrAdmin, access.AdminOnly, module.Journaled
	return []module.OpDef{
		{Op: api.OpSSHKeyList, Class: self, Effect: module.Read, Resource: owner, Handler: m.list},
		{Op: api.OpStateSSHKeys, Class: access.LinkOnly, Effect: module.Read, Resource: module.SystemResource, Handler: m.state},
		{Op: api.OpSSHKeyAdd, Class: self, Effect: j, Confirm: module.ConfirmClick, Resource: owner, Handler: m.add},
		{Op: api.OpSSHKeyDisable, Class: self, Effect: j, Confirm: module.ConfirmClick, Resource: owner, Handler: m.toggle(api.OpSSHKeyDisable)},
		{Op: api.OpSSHKeyEnable, Class: self, Effect: j, Confirm: module.ConfirmClick, Resource: owner, Handler: m.toggle(api.OpSSHKeyEnable)},
		{Op: api.OpSSHKeyRevoke, Class: self, Effect: j, Confirm: module.ConfirmHold, Resource: owner, Handler: m.toggle(api.OpSSHKeyRevoke)},
		{Op: api.OpSSHKeyRotate, Class: self, Effect: j, Confirm: module.ConfirmClick, Resource: owner, Handler: m.rotate},
		{Op: api.OpSSHKeyGenerate, Class: admin, Effect: j, Confirm: module.ConfirmClick, Resource: owner, Handler: m.generate},
		{Op: api.OpSSHKeyCleanup, Class: admin, Effect: j, Confirm: module.ConfirmClick, Resource: owner, Handler: m.cleanup,
			Recover: journal.Recoverer{Verify: func(ctx context.Context, op port.Operation) (bool, journal.Change, error) {
				ok, err := m.Files.Exists(path.Join(m.Env.Layout.Keys(), op.Subject))
				return err == nil && !ok, journal.Change{}, err
			}}},
	}
}

// target resolves a user whose keys airctl may manage.
func (m *Module) target(name string) (acct.User, error) {
	if err := validate.UserName(name, "user"); err != nil {
		return acct.User{}, err
	}
	if validate.ReservedUsers[name] {
		return acct.User{}, fault.New(fault.Denied, "keys of %s are not managed by airctl", name)
	}
	u, err := m.Directory.User(name)
	if err != nil {
		return acct.User{}, fault.New(fault.NotFound, "user %s does not exist", name)
	}
	if u.UID == 0 || (u.UID < 1000 && name != m.Env.OpsUser) {
		return acct.User{}, fault.New(fault.Denied, "keys of system account %s are not managed by airctl", name)
	}
	if u.Home == "" || !strings.HasPrefix(u.Home, "/") {
		return acct.User{}, fault.New(fault.Unsafe, "user %s has no absolute home directory", name)
	}
	return u, nil
}

func cred(u acct.User) port.Cred { return port.Cred{UID: u.UID, GID: u.GID} }

func (m *Module) live(ctx context.Context, u acct.User) (*sshkey.File, string, error) {
	content, _, err := m.Dropped.ReadKeys(ctx, cred(u), u.Home)
	if err != nil {
		return nil, "", err
	}
	return sshkey.ParseFile(content), content, nil
}

func (m *Module) records(ctx context.Context, user string) (map[string]sshkey.Record, error) {
	out := map[string]sshkey.Record{}
	err := m.Store.Read(ctx, func(tx Repo) error {
		rs, err := tx.ListKeys(user)
		for _, r := range rs {
			out[r.Fingerprint] = r
		}
		return err
	})
	return out, err
}

// Describe lists a user's keys: live file entries joined with airctl records.
func (m *Module) Describe(ctx context.Context, u acct.User) ([]api.SSHKeyInfo, error) {
	f, _, err := m.live(ctx, u)
	if err != nil {
		return nil, err
	}
	recs, err := m.records(ctx, u.Name)
	if err != nil {
		return nil, err
	}
	out := []api.SSHKeyInfo{}
	seen := map[string]bool{}
	for _, e := range f.Entries() {
		seen[e.Key.Fingerprint] = true
		ki := api.SSHKeyInfo{Fingerprint: e.Key.Fingerprint, Type: e.Key.Type, Comment: e.Key.Comment, Live: !e.Disabled, Status: "external"}
		if r, ok := recs[e.Key.Fingerprint]; ok {
			ki.Name, ki.Status, ki.Managed = r.Name, r.Status, true
		} else if e.Disabled {
			ki.Status = sshkey.StatusDisabled
		}
		out = append(out, ki)
	}
	for fp, r := range recs {
		if !seen[fp] {
			k, _ := sshkey.Parse(r.PublicKey)
			out = append(out, api.SSHKeyInfo{Fingerprint: fp, Type: k.Type, Comment: k.Comment, Name: r.Name, Status: r.Status, Managed: true})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Live && !out[j].Live })
	return out, nil
}

func (m *Module) list(c *module.Call) (any, error) {
	p := c.Params.(*api.SSHKeyListParams)
	name := p.User
	if name == "" {
		name = c.Subject.Host
	}
	if name == "" {
		return nil, fault.New(fault.Invalid, "%s is bound to no host account: name the user", c.Subject.User)
	}
	u, err := m.target(name)
	if err != nil {
		return nil, err
	}
	return m.Describe(c.Ctx, u)
}

// state answers state.sshkeys: the keys user.show reports (the CTL
// service's link only).
func (m *Module) state(c *module.Call) (any, error) {
	u, err := m.target(c.Params.(*api.UserParams).User)
	if err != nil {
		return nil, err
	}
	keys, err := m.Describe(c.Ctx, u)
	return api.StateSSHKeysResult{Keys: keys}, err
}

// edit applies mutate to the live file as one journaled operation.
func (m *Module) edit(c *module.Call, op api.Op, u acct.User, plan any,
	mutate func(f *sshkey.File) (add, remove []string, err error), commit func(tx Repo, now int64) error, extraUndo ...journal.Step) (string, error) {
	before, content, err := m.live(c.Ctx, u)
	if err != nil {
		return "", err
	}
	after := sshkey.ParseFile(content)
	add, remove, err := mutate(after)
	if err != nil {
		return "", err
	}
	if err := sshkey.CheckDelta(before, after, add, remove); err != nil {
		return "", err
	}
	o, err := m.Journal.Begin(c.Ctx, string(op), u.Name, c.Subject.UID, plan, nil)
	if err != nil {
		return "", err
	}
	c.OpID = o.ID()
	fail := func(err error) (string, error) { return "", o.Abort(c.Ctx, err) }
	backup := ""
	if content != "" {
		if backup, err = o.SaveBackup("authorized_keys", []byte(content)); err != nil {
			return fail(err)
		}
	}
	undo := append([]journal.Step{journal.NewStep(undoKeysRestore, keysBackup{UID: u.UID, GID: u.GID, Home: u.Home, Backup: backup})}, extraUndo...)
	if err := o.Undo(c.Ctx, undo...); err != nil {
		return fail(err)
	}
	if err := o.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	// Re-read right before writing: the delta must hold against the file
	// that is actually replaced.
	now, _, err := m.live(c.Ctx, u)
	if err != nil {
		return fail(err)
	}
	if strings.Join(now.Active(), ",") != strings.Join(before.Active(), ",") {
		return fail(fault.New(fault.Conflict, "authorized_keys of %s changed during the operation", u.Name))
	}
	if err := m.Dropped.WriteKeys(c.Ctx, cred(u), u.Home, after.Render()); err != nil {
		return fail(err)
	}
	if err := o.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	ts := m.Env.Now().Unix()
	if err := m.Journal.Commit(c.Ctx, o, func(tx Repo) error { return commit(tx, ts) }); err != nil {
		return fail(err)
	}
	if m.Env.Events != nil {
		m.Env.Events.Publish(c.Ctx, event.Kind(op), u.Name, strings.Join(append(add, remove...), ","))
	}
	return o.ID(), nil
}

func (m *Module) add(c *module.Call) (any, error) {
	p := c.Params.(*api.SSHKeyAddParams)
	u, err := m.target(p.User)
	if err != nil {
		return nil, err
	}
	k, err := sshkey.ParseSingle(p.PublicKey)
	if err != nil {
		return nil, err
	}
	if p.Name != "" {
		if err := validate.Label(p.Name, "name"); err != nil {
			return nil, err
		}
	}
	id, err := m.edit(c, api.OpSSHKeyAdd, u, map[string]string{"fingerprint": k.Fingerprint},
		func(f *sshkey.File) ([]string, []string, error) {
			if f.Has(k.Fingerprint) {
				return nil, nil, fault.New(fault.Conflict, "key %s is already in %s's authorized_keys", k.Fingerprint, u.Name)
			}
			return []string{k.Fingerprint}, nil, f.Add(k)
		},
		func(tx Repo, now int64) error {
			return tx.PutKey(sshkey.Record{User: u.Name, Fingerprint: k.Fingerprint, Name: p.Name, PublicKey: k.Line(),
				Status: sshkey.StatusActive, AddedBy: sshkey.AddedByAirctl, CreatedAt: now, UpdatedAt: now})
		})
	if err != nil {
		return nil, err
	}
	return api.OpResult{OpID: id, Message: "key " + k.Fingerprint + " added for " + u.Name}, nil
}

func (m *Module) managedKey(ctx context.Context, user, fp string) (sshkey.Record, error) {
	if err := validate.Fingerprint(fp); err != nil {
		return sshkey.Record{}, err
	}
	var r sshkey.Record
	err := m.Store.Read(ctx, func(tx Repo) error { var err error; r, err = tx.GetKey(user, fp); return err })
	if errors.Is(err, fault.NotFound) {
		return r, fault.New(fault.Denied, "key %s of %s was not added through airctl (external keys are read-only)", fp, user)
	}
	return r, err
}

func (m *Module) toggle(which api.Op) module.Handler {
	return func(c *module.Call) (any, error) {
		p := c.Params.(*api.SSHKeyRefParams)
		u, err := m.target(p.User)
		if err != nil {
			return nil, err
		}
		rec, err := m.managedKey(c.Ctx, u.Name, p.Fingerprint)
		if err != nil {
			return nil, err
		}
		status := map[api.Op]string{api.OpSSHKeyDisable: sshkey.StatusDisabled, api.OpSSHKeyEnable: sshkey.StatusActive, api.OpSSHKeyRevoke: sshkey.StatusRevoked}[which]
		id, err := m.edit(c, which, u, p, func(f *sshkey.File) ([]string, []string, error) {
			fp := p.Fingerprint
			active := slices.Contains(f.Active(), fp)
			switch which {
			case api.OpSSHKeyEnable:
				return []string{fp}, nil, f.Enable(fp)
			case api.OpSSHKeyDisable:
				if !active {
					return nil, nil, fault.New(fault.Conflict, "key %s is not active", fp)
				}
				if len(f.Active()) == 1 {
					return nil, nil, fault.New(fault.Conflict, "refusing to disable the last active key of %s", u.Name)
				}
				return nil, []string{fp}, f.Disable(fp)
			default: // revoke
				if active && len(f.Active()) == 1 {
					return nil, nil, fault.New(fault.Conflict, "refusing to revoke the last active key of %s", u.Name)
				}
				if !f.Has(fp) {
					return nil, nil, nil // already gone from the file; record only
				}
				return nil, []string{fp}, f.Remove(fp)
			}
		}, func(tx Repo, now int64) error {
			rec.Status, rec.UpdatedAt = status, now
			return tx.PutKey(rec)
		})
		if err != nil {
			return nil, err
		}
		return api.OpResult{OpID: id, Message: fmt.Sprintf("key %s of %s %s", p.Fingerprint, u.Name, status)}, nil
	}
}

func (m *Module) rotate(c *module.Call) (any, error) {
	p := c.Params.(*api.SSHKeyRotateParams)
	u, err := m.target(p.User)
	if err != nil {
		return nil, err
	}
	old, err := m.managedKey(c.Ctx, u.Name, p.OldFingerprint)
	if err != nil {
		return nil, err
	}
	k, err := sshkey.ParseSingle(p.PublicKey)
	if err != nil {
		return nil, err
	}
	id, err := m.edit(c, api.OpSSHKeyRotate, u, map[string]string{"old": old.Fingerprint, "new": k.Fingerprint},
		func(f *sshkey.File) ([]string, []string, error) {
			if f.Has(k.Fingerprint) {
				return nil, nil, fault.New(fault.Conflict, "new key is already present")
			}
			if err := f.Add(k); err != nil {
				return nil, nil, err
			}
			if !f.Has(old.Fingerprint) {
				return []string{k.Fingerprint}, nil, nil
			}
			return []string{k.Fingerprint}, []string{old.Fingerprint}, f.Remove(old.Fingerprint)
		},
		func(tx Repo, now int64) error {
			old.Status, old.UpdatedAt = sshkey.StatusRevoked, now
			if err := tx.PutKey(old); err != nil {
				return err
			}
			return tx.PutKey(sshkey.Record{User: u.Name, Fingerprint: k.Fingerprint, Name: old.Name, PublicKey: k.Line(),
				Status: sshkey.StatusActive, AddedBy: sshkey.AddedByAirctl, CreatedAt: now, UpdatedAt: now})
		})
	if err != nil {
		return nil, err
	}
	return api.OpResult{OpID: id, Message: "key " + old.Fingerprint + " replaced by " + k.Fingerprint}, nil
}

// generate creates a key pair whose private half stays in root's state
// directory and installs the public half for the user.
func (m *Module) generate(c *module.Call) (any, error) {
	p := c.Params.(*api.SSHKeyGenerateParams)
	u, err := m.target(p.User)
	if err != nil {
		return nil, err
	}
	label := p.Name
	if label == "" {
		label = "airctl"
	}
	if err := validate.Label(label, "name"); err != nil {
		return nil, err
	}
	dir := path.Join(m.Env.Layout.Keys(), u.Name)
	stamp := m.Env.Now().UTC().Format("20060102T150405")
	priv := path.Join(dir, label+"-"+stamp)
	for _, d := range []string{m.Env.Layout.Keys(), dir} {
		if err := m.Files.EnsureDir(d, layout.StateMode, 0, 0); err != nil {
			return nil, err
		}
	}
	if ok, _ := m.Files.Exists(priv); ok {
		return nil, fault.New(fault.Conflict, "a key %s already exists", priv)
	}
	pub, err := m.KeyGen.Generate(c.Ctx, priv, u.Name+"@airctl-"+label)
	if err != nil {
		_ = m.Files.Remove(priv)
		_ = m.Files.Remove(priv + ".pub")
		return nil, err
	}
	journal.Crashpoint(string(api.OpSSHKeyGenerate), journal.Staged)
	k, err := sshkey.ParseSingle(pub)
	if err != nil {
		return nil, err
	}
	id, err := m.edit(c, api.OpSSHKeyGenerate, u, map[string]string{"fingerprint": k.Fingerprint, "private": priv},
		func(f *sshkey.File) ([]string, []string, error) { return []string{k.Fingerprint}, nil, f.Add(k) },
		func(tx Repo, now int64) error {
			return tx.PutKey(sshkey.Record{User: u.Name, Fingerprint: k.Fingerprint, Name: label, PublicKey: k.Line(),
				Status: sshkey.StatusActive, AddedBy: sshkey.AddedByAirctl, CreatedAt: now, UpdatedAt: now})
		},
		journal.RemoveFile(priv), journal.RemoveFile(priv+".pub"))
	if err != nil {
		_ = m.Files.Remove(priv)
		_ = m.Files.Remove(priv + ".pub")
		return nil, err
	}
	return api.SSHKeyGenerateResult{OpID: id, Fingerprint: k.Fingerprint, PublicKey: k.Line(), PrivatePath: priv}, nil
}

func (m *Module) cleanup(c *module.Call) (any, error) {
	p := c.Params.(*api.UserParams)
	if err := validate.UserName(p.User, "user"); err != nil {
		return nil, err
	}
	dir := path.Join(m.Env.Layout.Keys(), p.User)
	if ok, err := m.Files.Exists(dir); err != nil || !ok {
		return api.OpResult{Message: "no staged keys for " + p.User}, err
	}
	o, err := m.Journal.Begin(c.Ctx, string(api.OpSSHKeyCleanup), p.User, c.Subject.UID, nil, nil)
	if err != nil {
		return nil, err
	}
	c.OpID = o.ID()
	fail := func(err error) (any, error) { return nil, o.Abort(c.Ctx, err) }
	if err := o.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	if err := m.Files.RemoveTree(dir); err != nil {
		return fail(err)
	}
	if err := o.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	if err := o.Commit(c.Ctx); err != nil {
		return fail(err)
	}
	return api.OpResult{OpID: o.ID(), Message: "staged private keys of " + p.User + " deleted"}, nil
}
