// Package system implements daemon-level use cases: health, the event
// stream, apt installs in transient units and the control-plane
// self-check.
package system

import (
	"context"
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Module is the system use-case module.
type Module struct {
	Env      module.Env
	Store    port.Store
	Journal  *journal.Journal
	Units    port.Units
	Files    port.Files
	Accounts port.Accounts
	Packages port.Packages
	Events   *Events
	AptGet   string // /usr/bin/apt-get
	// Drift returns (services with drift, services) for health.
	Drift func(ctx context.Context) (int, int, error)
}

// Defs returns the module's operations.
func (m *Module) Defs() []module.OpDef {
	return []module.OpDef{
		{Op: api.OpHealth, Resource: module.NoResource, Handler: m.health},
		{Op: api.OpEvents, Resource: module.NoResource, Handler: m.Events.handle},
		{Op: api.OpAptInstall, Resource: module.SystemResource, Handler: m.apt},
	}
}

// Recoverers: apt installs cannot be undone; a crashed install is committed
// if the package ended up installed and rolled back (nothing to undo)
// otherwise.
func (m *Module) Recoverers() map[string]journal.Recoverer {
	return map[string]journal.Recoverer{
		string(api.OpAptInstall): {Verify: func(ctx context.Context, op port.Operation) (bool, func(port.Tx) error, error) {
			ok, err := m.Packages.Installed(ctx, op.Subject)
			return err == nil && ok, nil, err
		}},
	}
}

func (m *Module) health(c *module.Call) (any, error) {
	var counts port.OpCounts
	var entries []audit.Entry
	if err := m.Store.Read(c.Ctx, func(tx port.Tx) error {
		var err error
		if counts, err = tx.CountOps(); err != nil {
			return err
		}
		entries, err = tx.AllAudit()
		return err
	}); err != nil {
		return nil, err
	}
	bad, _ := audit.Verify(entries)
	res := api.HealthResult{Operations: counts.Total, Failed: counts.RolledBack, Unfinished: counts.Unfinished,
		AuditRecords: int64(len(entries)), AuditChain: "ok"}
	if bad != 0 {
		res.AuditChain = fmt.Sprintf("broken at seq %d", bad)
	}
	if m.Drift != nil {
		d, n, err := m.Drift(c.Ctx)
		if err != nil {
			return nil, err
		}
		res.Drift, res.Services = d, n
	}
	return res, nil
}

func (m *Module) apt(c *module.Call) (any, error) {
	pkg := c.Params.(*api.AptInstallParams).Package
	if err := validate.Package(pkg); err != nil {
		return nil, err
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpAptInstall), pkg, c.Subject.UID, nil, nil)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	if err := op.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	unit := "airctl-apt-" + strings.ReplaceAll(strings.ToLower(op.ID()), "t", "-") + ".service"
	argv := []string{m.AptGet, "install", "-y", "--no-install-recommends", "--", pkg}
	res, code, err := m.Units.RunTransient(c.Ctx, unit, argv, []string{"DEBIAN_FRONTEND=noninteractive", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"})
	if err != nil {
		return fail(fault.New(fault.Exec, "apt-get install %s failed (job %s, exit %d); see journalctl -u %s", pkg, res, code, unit))
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	if err := op.Commit(c.Ctx, nil); err != nil {
		return fail(err)
	}
	m.Events.Publish(c.Ctx, "apt.installed", pkg, unit)
	return api.OpResult{OpID: op.ID(), Message: "package " + pkg + " installed (unit " + unit + ")"}, nil
}

// SelfCheck verifies the control plane before the daemon serves (C6):
// the executable and configuration are sealed, the root keeps its sticky
// bit, and the state directory and database are root-only.
func SelfCheck(files port.Files, l layout.Layout, executable, config string) error {
	for _, p := range []string{executable, config} {
		if err := files.AssertSealedChain(p); err != nil {
			return fmt.Errorf("control plane not sealed: %w", err)
		}
	}
	fi, err := files.Stat(l.Root)
	if err != nil {
		return err
	}
	if fi.UID != 0 || fi.Mode&0o1000 == 0 || fi.Mode&0o002 != 0 {
		return fmt.Errorf("root %s must be root-owned, sticky and not world-writable (mode %o uid %d)", l.Root, fi.Mode, fi.UID)
	}
	for _, p := range []string{l.System(), l.State()} {
		if err := files.AssertSealedChain(p); err != nil {
			return fmt.Errorf("control plane not sealed: %w", err)
		}
	}
	st, err := files.Stat(l.State())
	if err != nil {
		return err
	}
	if st.Mode&0o077 != 0 {
		return fmt.Errorf("state directory %s must be 0700 (mode %o)", l.State(), st.Mode)
	}
	db, err := files.Stat(l.DB())
	if err == nil && (db.UID != 0 || db.Mode&0o077 != 0) {
		return fmt.Errorf("database %s must be root 0600 (mode %o uid %d)", l.DB(), db.Mode, db.UID)
	}
	return nil
}
