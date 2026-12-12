// Package secret is the secret use case: the database keeps only
// references and metadata; each version's value is encrypted with
// systemd-creds into its own file, delivered to services by systemd
// (LoadCredentialEncrypted=), rotated as a first-class operation, and
// never appears in units, audit, events, journal plans or responses.
package secret

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/redact"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/secretref"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// MaxValue bounds a secret value.
const MaxValue = 64 << 10

// Contract declares the module to the composition root. Rotation needs
// the service module to re-deliver credentials; the service module in
// turn resolves credentials through the Resolver, a separate read-side
// component, so the two never depend on each other in a cycle.
var Contract = module.Contract{
	Module:   "secret",
	Owns:     []string{"SecretRepo"},
	Requires: []module.Name{"service.redeliverer", "notify.notifier"},
	Emits:    []string{"secret"},
}

// ResolverContract declares the read side: credential references →
// encrypted files, for unit rendering.
var ResolverContract = module.Contract{
	Module:   "secret.resolver",
	Provides: []module.Name{"secret.resolver"},
}

// Repo is what the module persists: secrets and their versions.
type Repo = port.SecretRepo

// Redeliverer re-delivers credentials to an installed service during a
// rotation: it re-renders the service on the override and returns the
// database change to commit with the rotation (all or nothing).
type Redeliverer interface {
	Redeliver(ctx context.Context, op *journal.Op, service string, override map[string]string) (journal.Change, error)
}

// Module is the secret use-case module.
type Module struct {
	Env      module.Env
	Store    port.UnitOfWork[Repo]
	Journal  journal.Scope[Repo]
	Creds    port.Creds
	Files    port.Files
	Services Redeliverer
}

// Ops is the module's operation table. Every write rolls back an
// unfinished operation (its undo removes the version file it wrote and
// re-delivers the old one).
func (m *Module) Ops() []module.OpDef {
	admin, j := access.AdminOnly, module.Journaled
	return []module.OpDef{
		{Op: api.OpSecretSet, Class: admin, Effect: j, Confirm: module.ConfirmClick, Resource: resource, Handler: m.set},
		{Op: api.OpSecretRotate, Class: admin, Effect: j, Confirm: module.ConfirmClick, Resource: resource, Handler: m.rotate},
		{Op: api.OpSecretList, Class: admin, Effect: module.Read, Resource: module.NoResource, Handler: m.list},
		{Op: api.OpSecretShow, Class: admin, Effect: module.Read, Resource: resource, Handler: m.show},
		{Op: api.OpSecretDelete, Class: admin, Effect: j, Confirm: module.ConfirmHold, Resource: resource, Handler: m.delete},
		{Op: api.OpSecretPrune, Class: admin, Effect: j, Confirm: module.ConfirmHold, Resource: resource, Handler: m.prune},
	}
}

func resource(_ context.Context, _ access.Subject, params any) (access.Resource, error) {
	var name string
	switch p := params.(type) {
	case *api.SecretSetParams:
		name = p.Name
	case *api.NameParams:
		name = p.Name
	}
	return access.Resource{Kind: access.Secret, Name: name}, nil
}

func (m *Module) versionPath(name string, v int) string {
	return secretref.VersionPath(m.Env.Layout.State(), secretref.Ref{Name: name}, v)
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
	if len(v) > MaxValue {
		return fault.New(fault.Invalid, "the secret value exceeds %d bytes", MaxValue)
	}
	return nil
}

// unchanged fails Begin if the secret moved (or, for a new one, exists).
func unchanged(name string, revision int64) func(Repo) error {
	return func(tx Repo) error {
		cur, err := tx.GetSecret(name)
		switch {
		case revision == 0 && err == nil:
			return fault.New(fault.Conflict, "secret %s exists; use secret rotate", name)
		case revision == 0 && errors.Is(err, fault.NotFound):
			return nil
		case err != nil:
			return err
		case cur.Revision != revision:
			return fault.New(fault.Conflict, "secret %s changed concurrently", name)
		}
		return nil
	}
}

// ensureDirs creates the secret's directory chain (0700 root) and
// registers the removal of what it created.
func (m *Module) ensureDirs(ctx context.Context, op *journal.Op, name string) error {
	chain := []string{m.Env.Layout.Secrets()}
	for p := name; p != "." && p != ""; p = path.Dir(p) {
		chain = append(chain, path.Join(m.Env.Layout.Secrets(), p))
	}
	sort.Slice(chain, func(i, j int) bool { return len(chain[i]) < len(chain[j]) })
	var created []string
	for _, d := range chain {
		ok, err := m.Files.Exists(d)
		if err != nil {
			return err
		}
		if !ok {
			created = append([]string{d}, created...) // deepest first
		}
	}
	if len(created) > 0 {
		if err := op.Undo(ctx, journal.RemoveDirs(created)); err != nil {
			return err
		}
	}
	for _, d := range chain {
		if err := m.Files.EnsureDir(d, 0o700, 0, 0); err != nil {
			return err
		}
	}
	return nil
}

// write encrypts value as version v (undo: remove the file) and proves it
// decrypts. The value is cleared before write returns.
func (m *Module) write(ctx context.Context, op *journal.Op, name string, v int, value []byte) (port.SecretVersion, error) {
	defer clear(value)
	p := m.versionPath(name, v)
	cipher, err := m.Creds.Encrypt(ctx, value)
	if err != nil {
		return port.SecretVersion{}, fmt.Errorf("encrypt secret %s: %w", name, err)
	}
	if err := op.Undo(ctx, journal.RemoveFile(p)); err != nil {
		return port.SecretVersion{}, err
	}
	if err := op.Prepared(ctx); err != nil {
		return port.SecretVersion{}, err
	}
	if err := m.Files.CreateExcl(p, cipher, 0o600, 0, 0); err != nil {
		return port.SecretVersion{}, err
	}
	if err := m.Creds.Check(ctx, cipher); err != nil {
		return port.SecretVersion{}, fmt.Errorf("secret %s version %d does not decrypt: %w", name, v, err)
	}
	sum := sha256.Sum256(cipher)
	return port.SecretVersion{Name: name, Version: v, Path: p, CipherSHA: hex.EncodeToString(sum[:]), State: port.SecretActive, CreatedAt: m.Env.Now().Unix()}, nil
}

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
	if err := checkNote(p.Note); err != nil {
		return nil, err
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpSecretSet), p.Name, c.Subject.UID,
		map[string]any{"name": p.Name, "version": 1, "path": m.versionPath(p.Name, 1)}, unchanged(p.Name, 0))
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	if err := m.ensureDirs(c.Ctx, op, p.Name); err != nil {
		return fail(err)
	}
	ver, err := m.write(c.Ctx, op, p.Name, 1, p.Value)
	if err != nil {
		return fail(err)
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	now := m.Env.Now().Unix()
	err = m.Journal.Commit(c.Ctx, op, func(tx Repo) error {
		if err := tx.PutSecret(port.SecretMeta{Name: p.Name, Current: 1, Note: p.Note, CreatedBy: c.Subject.Name(), CreatedAt: now}, 0); err != nil {
			return err
		}
		return tx.PutVersion(ver)
	})
	if err != nil {
		return fail(err)
	}
	m.publish(c.Ctx, "secret.set", p.Name, "version 1")
	return api.OpResult{OpID: op.ID(), Message: fmt.Sprintf("secret %s stored (version 1); reference it as %s", p.Name, secretref.Ref{Name: p.Name})}, nil
}

// rotate implements secret.rotate: version v+1 becomes current and every
// installed service bound to the secret is re-rendered and restarted on
// it, all or nothing; the old version is kept (retiring) until pruned.
func (m *Module) rotate(c *module.Call) (any, error) {
	p := c.Params.(*api.SecretSetParams)
	defer clear(p.Value)
	if err := checkValue(p.Value); err != nil {
		return nil, err
	}
	if err := checkNote(p.Note); err != nil {
		return nil, err
	}
	meta, _, binds, err := m.load(c.Ctx, p.Name)
	if err != nil {
		return nil, err
	}
	services := boundServices(binds)
	next := meta.Current + 1
	op, err := m.Journal.Begin(c.Ctx, string(api.OpSecretRotate), p.Name, c.Subject.UID,
		map[string]any{"name": p.Name, "from": meta.Current, "to": next, "path": m.versionPath(p.Name, next), "services": services},
		unchanged(p.Name, meta.Revision))
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	ver, err := m.write(c.Ctx, op, p.Name, next, p.Value)
	if err != nil {
		return fail(err)
	}
	var redelivered []journal.Change
	for _, s := range services {
		ch, err := m.Services.Redeliver(c.Ctx, op, s, map[string]string{p.Name: ver.Path})
		if err != nil {
			return fail(fmt.Errorf("redeliver %s to %s: %w", p.Name, s, err))
		}
		redelivered = append(redelivered, ch)
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	now := m.Env.Now().Unix()
	err = m.Journal.Commit(c.Ctx, op, func(tx Repo) error {
		vs, err := tx.ListVersions(p.Name)
		if err != nil {
			return err
		}
		for _, v := range vs {
			if v.State == port.SecretActive {
				v.State = port.SecretRetiring
				if err := tx.PutVersion(v); err != nil {
					return err
				}
			}
		}
		if err := tx.PutVersion(ver); err != nil {
			return err
		}
		meta.Current, meta.RotatedAt = next, now
		if p.Note != "" {
			meta.Note = p.Note
		}
		return tx.PutSecret(meta, meta.Revision)
	}, redelivered...)
	if err != nil {
		return fail(err)
	}
	m.publish(c.Ctx, "secret.rotated", p.Name, fmt.Sprintf("version %d → %d", next-1, next))
	m.Env.Notify(c.Ctx, notify.Draft{Topic: "secret.rotated", Severity: notify.Info, Subject: p.Name,
		Title: fmt.Sprintf("secret %s rotated to version %d", p.Name, next), Body: "re-delivered to: " + or(strings.Join(services, ", "), "(no installed service)"),
		Audience: notify.Audience{Kind: notify.Admins}})
	return api.OpResult{OpID: op.ID(), Message: fmt.Sprintf("secret %s rotated to version %d (re-delivered to %d service(s)); prune the old version with secret prune", p.Name, next, len(services))}, nil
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

// delete implements secret.delete: refused while a service references
// the secret. Files go after the commit; a crash in between leaves files
// the startup sweep removes.
func (m *Module) delete(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	meta, vs, binds, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	if len(binds) > 0 {
		return nil, fault.New(fault.Conflict, "secret %s is referenced by %s; remove the credentials first", name, strings.Join(boundServices(binds), ", "))
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpSecretDelete), name, c.Subject.UID, map[string]any{"name": name, "versions": len(vs)}, unchanged(name, meta.Revision))
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	err = m.Journal.Commit(c.Ctx, op, func(tx Repo) error {
		if bs, err := tx.Bindings(name); err != nil || len(bs) > 0 {
			return errors.Join(err, fault.New(fault.Conflict, "secret %s became referenced", name))
		}
		return tx.DeleteSecret(name, meta.Revision)
	})
	if err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	for _, v := range vs {
		_ = m.Files.Remove(v.Path)
	}
	m.removeEmptyDirs(name)
	m.publish(c.Ctx, "secret.deleted", name, "")
	return api.OpResult{OpID: op.ID(), Message: "secret " + name + " deleted"}, nil
}

// prune implements secret.prune: retiring versions (no unit uses them
// since the rotation re-delivered every bound service) are removed.
func (m *Module) prune(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	meta, vs, _, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	var gone []port.SecretVersion
	for _, v := range vs {
		if v.State == port.SecretRetiring && v.Version != meta.Current {
			gone = append(gone, v)
		}
	}
	if len(gone) == 0 {
		return api.OpResult{Message: "secret " + name + " has no retiring version"}, nil
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpSecretPrune), name, c.Subject.UID, map[string]any{"name": name, "versions": len(gone)}, unchanged(name, meta.Revision))
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	err = m.Journal.Commit(c.Ctx, op, func(tx Repo) error {
		for _, v := range gone {
			v.State = port.SecretRetired
			if err := tx.PutVersion(v); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	for _, v := range gone {
		_ = m.Files.Remove(v.Path)
	}
	m.publish(c.Ctx, "secret.pruned", name, fmt.Sprintf("%d version(s)", len(gone)))
	return api.OpResult{OpID: op.ID(), Message: fmt.Sprintf("secret %s: %d old version(s) removed", name, len(gone))}, nil
}

func (m *Module) removeEmptyDirs(name string) {
	for p := name; p != "." && p != ""; p = path.Dir(p) {
		_ = m.Files.RemoveEmptyDir(path.Join(m.Env.Layout.Secrets(), p))
	}
}

func (m *Module) info(meta port.SecretMeta, vs []port.SecretVersion, bs []port.SecretBinding) api.SecretInfo {
	in := api.SecretInfo{Name: meta.Name, Ref: secretref.Ref{Name: meta.Name}.String(), Current: meta.Current, Revision: meta.Revision,
		Note: meta.Note, CreatedBy: meta.CreatedBy, CreatedAt: meta.CreatedAt, RotatedAt: meta.RotatedAt,
		Versions: []api.SecretVersionInfo{}, Bindings: []string{}, KeyMode: m.Creds.KeyMode()}
	for _, v := range vs {
		in.Versions = append(in.Versions, api.SecretVersionInfo{Version: v.Version, State: v.State, CreatedAt: v.CreatedAt})
	}
	for _, b := range bs {
		in.Bindings = append(in.Bindings, b.Service+"/"+b.Credential)
	}
	return in
}

func (m *Module) show(c *module.Call) (any, error) {
	meta, vs, bs, err := m.load(c.Ctx, c.Params.(*api.NameParams).Name)
	if err != nil {
		return nil, err
	}
	return m.info(meta, vs, bs), nil
}

func (m *Module) list(c *module.Call) (any, error) {
	res := api.SecretListResult{Secrets: []api.SecretInfo{}}
	err := m.Store.Read(c.Ctx, func(tx Repo) error {
		all, err := tx.ListSecrets()
		if err != nil {
			return err
		}
		for _, meta := range all {
			vs, err := tx.ListVersions(meta.Name)
			if err != nil {
				return err
			}
			bs, err := tx.Bindings(meta.Name)
			if err != nil {
				return err
			}
			res.Secrets = append(res.Secrets, m.info(meta, vs, bs))
		}
		return nil
	})
	return res, err
}

// Resolver is the read side of the module (see ResolverContract).
type Resolver struct {
	Store  port.Reader[Repo]
	Layout layout.Layout
}

// Paths implements service.SecretResolver: credential name → encrypted
// file of the secret's current version (or override[secret]).
func (r *Resolver) Paths(ctx context.Context, creds []svc.Credential, override map[string]string) (map[string]string, error) {
	out := map[string]string{}
	err := r.Store.Read(ctx, func(tx Repo) error {
		for _, c := range creds {
			ref, err := secretref.Parse(c.Ref)
			if err != nil {
				return err
			}
			if p, ok := override[ref.Name]; ok {
				out[c.Name] = p
				continue
			}
			meta, err := tx.GetSecret(ref.Name)
			if errors.Is(err, fault.NotFound) {
				return fault.New(fault.NotFound, "credential %s references secret %s, which does not exist", c.Name, ref.Name)
			}
			if err != nil {
				return err
			}
			out[c.Name] = secretref.VersionPath(r.Layout.State(), secretref.Ref{Name: ref.Name}, meta.Current)
		}
		return nil
	})
	return out, err
}

func checkNote(n string) error {
	if len(n) > 200 || redact.Carries(n) || strings.ContainsFunc(n, func(r rune) bool { return r < 0x20 }) {
		return fault.New(fault.Invalid, "the note must be at most 200 printable bytes and must not look like a secret")
	}
	return nil
}

func or(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func (m *Module) publish(ctx context.Context, kind event.Kind, subject, data string) {
	if m.Env.Events != nil {
		m.Env.Events.Publish(ctx, kind, subject, data)
	}
}
