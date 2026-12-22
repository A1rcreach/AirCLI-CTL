package plan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Services is the machine module of service registrations:
// service.register (the facts of a service, and its directories),
// service.forget and service.backup. A registration is written at once
// and restored by its undo; created directories are removed again.
type Services struct {
	Store     port.UnitOfWork[port.RegistryRepo]
	Files     spi.Files
	Dropped   spi.Dropped
	Directory spi.Directory
	Layout    layout.Layout
	OpsUser   string
	OpsGroup  string
	Clock     clock.Clock
	// Privileged names the services that may be registered to run as
	// root:root (the host agent configuration's privileged_services).
	Privileged []string
	// Protected are the units no service may name (the host agent's and the
	// control service's own): the one place that keeps airctl from acting on
	// itself through a service.
	Protected []string
	// Roots places a service directory: its home must be a managed
	// service root and its group fit the root's pattern.
	Roots port.RootCatalog
}

const undoRegistration = "plan.service.restore"

// previous is the undo payload of a registration step: the registration
// before the step (Absent: there was none).
type previous struct {
	Absent bool            `json:"absent"`
	Was    machine.Service `json:"was"`
}

// Intents names the intents the module performs.
func (m *Services) Intents() []api.Intent {
	return []api.Intent{api.IntentServiceRegister, api.IntentServiceForget, api.IntentServiceBackup}
}

func decodeStrict(raw []byte, v any) error {
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return fault.User(fault.Invalid, "err.detail.plan.payload", nil, "plan payload: %v", err)
	}
	return nil
}

// registration turns a register step into the registration it stores.
func registration(s api.Step) (machine.Service, error) {
	var p api.ServiceRegistration
	if err := decodeStrict(s.Payload, &p); err != nil {
		return machine.Service{}, err
	}
	r := machine.Service{Name: s.Target, Home: p.Home, Group: p.Group, ExpectDir: p.Dir, Origin: p.Origin, Ref: module.DomainRef(p.Ref), Installed: p.Installed, Revision: p.Revision,
		RunUser: p.RunUser, RunGroup: p.RunGroup, Program: p.Program, Dirs: p.Dirs,
		Monitor: machine.Monitor{Enabled: p.Monitor.Enabled, Paths: p.Monitor.Paths, Anchors: p.Monitor.Anchors, Ports: p.Monitor.Ports, ExternalDeps: p.Monitor.ExternalDeps}}
	return r, r.Check()
}

// Check is the safety floor of a registration step.
func (m *Services) Check(s api.Step) error {
	if err := validate.ServiceName(s.Target); err != nil {
		return err
	}
	if s.Expect != "" {
		return fault.User(fault.Invalid, "err.detail.service.step_no_expect", nil, "a service step carries no expect")
	}
	switch s.Intent {
	case api.IntentServiceRegister:
		r, err := registration(s)
		if err != nil {
			return err
		}
		if u := r.Ref.Unit(); slices.Contains(m.Protected, u) {
			return fault.User(fault.SafetyCheck, "err.detail.service.protected", map[string]string{"unit": u}, "%s is protected", u)
		}
	case api.IntentServiceForget:
		if len(s.Payload) > 0 {
			return fault.User(fault.Invalid, "err.detail.plan.intent_no_payload", map[string]string{"intent": string(s.Intent)}, "service.forget carries no payload")
		}
	case api.IntentServiceBackup:
		var p api.ServiceBackup
		if err := decodeStrict(s.Payload, &p); err != nil {
			return err
		}
		if p.Archive == "" || path.Base(p.Archive) != p.Archive || strings.HasPrefix(p.Archive, ".") || !strings.HasSuffix(p.Archive, ".tar.gz") {
			return fault.User(fault.Invalid, "err.detail.plan.backup_archive_name", map[string]string{"archive": p.Archive}, "service.backup: %q is not an archive file name", p.Archive)
		}
	}
	return nil
}

// Run performs one step.
func (m *Services) Run(ctx context.Context, op *journal.Op, s api.Step) ([]machine.Owned, error) {
	switch s.Intent {
	case api.IntentServiceRegister:
		r, err := registration(s)
		if err != nil {
			return nil, err
		}
		return nil, m.register(ctx, op, r)
	case api.IntentServiceForget:
		return nil, m.forget(ctx, op, s.Target)
	default:
		var p api.ServiceBackup
		if err := decodeStrict(s.Payload, &p); err != nil {
			return nil, err
		}
		return nil, m.backup(ctx, op, s.Target, p.Archive)
	}
}

// remember records the undo that puts the current registration of name
// back.
func (m *Services) remember(ctx context.Context, op *journal.Op, name string) error {
	var prev previous
	err := m.Store.Read(ctx, func(tx port.RegistryRepo) error {
		var err error
		prev.Was, err = tx.Registration(name)
		return err
	})
	if errors.Is(err, fault.NotFound) {
		prev = previous{Absent: true, Was: machine.Service{Name: name}}
	} else if err != nil {
		return err
	}
	return op.Undo(ctx, journal.NewStep(undoRegistration, prev))
}

// privilegedRoot reports a privileged service registered to run as
// root:root, the one run account CheckRunAs refuses that the host agent
// configuration allows; every other account of it is still checked.
func (m *Services) privilegedRoot(r machine.Service) bool {
	return r.RunUser == "root" && r.RunGroup == "root" && slices.Contains(m.Privileged, r.Name)
}

func (m *Services) register(ctx context.Context, op *journal.Op, r machine.Service) error {
	if r.HasDir() && r.Ref.Kind == runtimes.Systemd && (r.RunUser != m.OpsUser || r.RunGroup != m.OpsGroup) && !m.privilegedRoot(r) {
		if err := account.CheckRunAs(module.Accounts(m.Directory), r.RunUser, r.RunGroup); err != nil {
			return err
		}
	}
	if err := m.remember(ctx, op, r.Name); err != nil {
		return err
	}
	if r.HasDir() {
		home, target, err := m.place(ctx, r)
		if err != nil {
			return err
		}
		if err := m.ensureDirs(ctx, op, home, target, r); err != nil {
			return err
		}
	}
	r.UpdatedAt = m.Clock.Now().Unix()
	return m.Store.Write(ctx, func(tx port.RegistryRepo) error { return tx.PutRegistration(r) })
}

func (m *Services) forget(ctx context.Context, op *journal.Op, name string) error {
	if err := m.remember(ctx, op, name); err != nil {
		return err
	}
	return m.Store.Write(ctx, func(tx port.RegistryRepo) error { return tx.DeleteRegistration(name) })
}

func (m *Services) opsIDs() (int, int, error) {
	u, err := m.Directory.User(m.OpsUser)
	if err != nil {
		return 0, 0, err
	}
	g, err := m.Directory.Group(m.OpsGroup)
	if err != nil {
		return 0, 0, err
	}
	return int(u.UID), int(g.GID), nil
}

// place is the managed service root a service lives in and its
// directory there: the root places it by its pattern
// (layout.ServiceRoot.Dir, the one computation of a service directory).
func (m *Services) place(ctx context.Context, r machine.Service) (layout.ServiceRoot, string, error) {
	roots, err := m.Roots.Catalog(ctx)
	if err != nil {
		return layout.ServiceRoot{}, "", err
	}
	home, err := roots.Managed(r.Home)
	if err != nil {
		return home, "", err
	}
	dir, err := home.Dir(r.Group, r.Name)
	if err != nil {
		return home, "", err
	}
	if r.ExpectDir != "" && r.ExpectDir != dir {
		return home, "", fault.User(fault.Conflict, "err.detail.service.service_control_service_placed_service_root", map[string]string{"service": fmt.Sprint(r.Name), "placed": fmt.Sprint(r.ExpectDir), "root": fmt.Sprint(home.Name), "want": dir}, "service %s: the control service placed it in %s, the service root %s places it in %s", r.Name, r.ExpectDir, home.Name, dir)
	}
	return home, dir, nil
}

// ensureDirs creates the service root, group and service directories
// (root-owned) and the subdirectories (writable by the ops group) that
// are missing, parents first; the undo removes the created ones again,
// children first. Existing directories are left as they are: every write
// re-registers the service, and an admin's sealing of an exception
// service's directory (root-owned, 0755) must survive it.
func (m *Services) ensureDirs(ctx context.Context, op *journal.Op, home layout.ServiceRoot, target string, r machine.Service) error {
	opsUID, opsGID, err := m.opsIDs()
	if err != nil {
		return err
	}
	type dir struct {
		path string
		mode uint32
		uid  int
	}
	// A managed root lies below the install root (layout.CheckRoots), at
	// any depth: the levels between them are made like the root itself.
	var dirs []dir
	if rel, ok := strings.CutPrefix(home.Path, m.Layout.Root+"/"); ok {
		p := m.Layout.Root
		for _, seg := range strings.Split(rel, "/") {
			p = path.Join(p, seg)
			dirs = append(dirs, dir{p, layout.HomeMode, 0})
		}
	} else {
		return fault.User(fault.SafetyCheck, "err.detail.service.root_is_not_below", map[string]string{"root": fmt.Sprint(home.Name), "value": fmt.Sprint(home.Path), "below": fmt.Sprint(m.Layout.Root)}, "service root %s (%s) is not below %s", home.Name, home.Path, m.Layout.Root)
	}
	if r.Group != "" {
		g := home.Path
		for _, seg := range strings.Split(r.Group, "/") {
			g = path.Join(g, seg)
			dirs = append(dirs, dir{g, layout.HomeMode, 0})
		}
	}
	dirs = append(dirs, dir{target, layout.ServiceMode, 0})
	for _, d := range r.Dirs {
		dirs = append(dirs, dir{path.Join(target, d), layout.ServiceSubMode, opsUID})
	}
	var missing []string
	var create []dir
	for _, d := range dirs {
		ok, err := m.Files.Exists(d.path)
		if err != nil {
			return err
		}
		if !ok {
			missing = append(missing, d.path)
			create = append(create, d)
		}
	}
	if len(missing) > 0 {
		rev := make([]string, len(missing))
		for i := range missing {
			rev[i] = missing[len(missing)-1-i]
		}
		if err := op.Undo(ctx, journal.RemoveDirs(rev)); err != nil {
			return err
		}
	}
	for _, d := range create {
		if err := m.Files.EnsureDir(d.path, d.mode, d.uid, opsGID); err != nil {
			return err
		}
	}
	return nil
}

// backup archives the service directory, read by a child running as the
// registered run identity (C3/L1), into a root-only partial file that is
// published as root:ops 0640 under <root>/.airctl/backups/services/<name>/.
func (m *Services) backup(ctx context.Context, op *journal.Op, name, archive string) error {
	var r machine.Service
	if err := m.Store.Read(ctx, func(tx port.RegistryRepo) error {
		var err error
		r, err = tx.Registration(name)
		return err
	}); err != nil {
		if errors.Is(err, fault.NotFound) {
			return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "service", "name": fmt.Sprint(name)}, "service %s is not registered", name)
		}
		return err
	}
	if !r.HasDir() {
		return fault.User(fault.Conflict, "err.detail.service.has_no_service_directory", map[string]string{"service": fmt.Sprint(name)}, "service %s has no service directory", name)
	}
	_, src, err := m.place(ctx, r)
	if err != nil {
		return err
	}
	user, group := r.RunUser, r.RunGroup
	if user == "" {
		user, group = m.OpsUser, m.OpsGroup
	}
	u, err := m.Directory.User(user)
	if err != nil {
		return err
	}
	g, err := m.Directory.Group(group)
	if err != nil {
		return err
	}
	if u.UID == 0 || g.GID == 0 {
		return fault.User(fault.SafetyCheck, "err.detail.plan.refusing_archive_uid_gid_0", nil, "refusing to archive as uid/gid 0")
	}
	_, opsGID, err := m.opsIDs()
	if err != nil {
		return err
	}
	dir := path.Join(m.Layout.ServiceBackups(), name)
	final := path.Join(dir, archive)
	partial := path.Join(dir, "."+archive+".partial")
	if err := op.Undo(ctx, journal.RemoveFile(final), journal.RemoveFile(partial)); err != nil {
		return err
	}
	for _, d := range []string{m.Layout.ServiceBackups(), dir} {
		if err := m.Files.EnsureDir(d, layout.ServiceBackupsMode, 0, opsGID); err != nil {
			return err
		}
	}
	w, err := m.Files.OpenCreate(partial, 0o600, 0, 0)
	if err != nil {
		return err
	}
	terr := m.Dropped.Tar(ctx, spi.Cred{UID: u.UID, GID: g.GID}, src, w)
	cerr := w.Close()
	if terr != nil {
		return terr
	}
	if cerr != nil {
		return cerr
	}
	if err := m.Files.SetOwnerMode(partial, layout.ArchiveMode, 0, opsGID); err != nil {
		return err
	}
	return m.Files.Rename(partial, final)
}

// RegisterCompensators registers the registration undo with j.
func (m *Services) RegisterCompensators(j *journal.Journal) {
	journal.Compensate(j, undoRegistration, func(ctx context.Context, p previous) error {
		return m.Store.Write(ctx, func(tx port.RegistryRepo) error {
			if p.Absent {
				return tx.DeleteRegistration(p.Was.Name)
			}
			return tx.PutRegistration(p.Was)
		})
	})
}
