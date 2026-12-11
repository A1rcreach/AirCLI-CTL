// Package service implements the service use cases: managed services
// (create → install → lifecycle → uninstall → delete), adoption of external
// units, registrations, run-as/sandbox exceptions, backups and status.
package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/kit"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/ports"
	"github.com/A1rcreach/AirCLI-CTL/internal/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
)

// Module is the service use-case module.
type Module struct {
	Env       kit.Env
	Store     ports.Store
	Journal   *journal.Journal
	Units     ports.Units
	UnitFiles ports.UnitFiles
	Files     ports.Files
	Accounts  ports.Accounts
	Dropped   ports.Dropped
	Ports     ports.Ports
	// Drift returns the drifted fields per service (wired to the
	// reconcile module by the composition root).
	Drift func(ctx context.Context) (map[string][]string, error)
}

// Handlers returns the module's operations.
func (m *Module) Handlers() kit.Handlers {
	return kit.Handlers{
		api.OpServiceCreate:         m.create,
		api.OpServiceDelete:         m.delete,
		api.OpServiceInstall:        m.install,
		api.OpServiceStart:          m.lifecycle(api.OpServiceStart),
		api.OpServiceStop:           m.lifecycle(api.OpServiceStop),
		api.OpServiceRestart:        m.lifecycle(api.OpServiceRestart),
		api.OpServiceDisable:        m.lifecycle(api.OpServiceDisable),
		api.OpServiceUninstall:      m.uninstall,
		api.OpServiceList:           m.list,
		api.OpServiceStatus:         m.status,
		api.OpServiceLogs:           m.logs,
		api.OpServiceUnit:           m.unit,
		api.OpServiceBackup:         m.backup,
		api.OpServiceAdopt:          m.adopt,
		api.OpServiceRestore:        m.restore,
		api.OpServiceRegister:       m.register,
		api.OpServiceApproveRunAs:   m.approveRunAs,
		api.OpServiceRevokeRunAs:    m.revoke(svc.ApprovalRunAs),
		api.OpServiceApproveSandbox: m.approveSandbox,
		api.OpServiceRevokeSandbox:  m.revoke(svc.ApprovalSandbox),
		api.OpServiceSetDesired:     m.setDesired,
		api.OpStatus:                m.statusAll,
	}
}

// Recoverers returns recoverers for every write operation of the module.
// Every type rolls back an unfinished operation; undo material is complete
// before each side effect, so rollback restores the previous live state.
func (m *Module) Recoverers() map[string]journal.Recoverer {
	out := map[string]journal.Recoverer{}
	for _, op := range []api.Op{api.OpServiceCreate, api.OpServiceDelete, api.OpServiceInstall, api.OpServiceStart,
		api.OpServiceStop, api.OpServiceRestart, api.OpServiceDisable, api.OpServiceUninstall, api.OpServiceBackup,
		api.OpServiceAdopt, api.OpServiceRestore, api.OpServiceRegister, api.OpServiceApproveRunAs,
		api.OpServiceRevokeRunAs, api.OpServiceApproveSandbox, api.OpServiceRevokeSandbox, api.OpServiceSetDesired} {
		out[string(op)] = journal.Recoverer{}
	}
	return out
}

func unitName(name string) string { return name + ".service" }

func (m *Module) load(ctx context.Context, name string) (svc.Record, map[string]svc.Approval, error) {
	if err := validate.ServiceName(name); err != nil {
		return svc.Record{}, nil, err
	}
	var rec svc.Record
	apps := map[string]svc.Approval{}
	err := m.Store.Read(ctx, func(tx ports.Tx) error {
		var err error
		if rec, err = tx.GetService(name); err != nil {
			if errors.Is(err, ports.ErrNotFound) {
				return kit.NotFound("service %s is not registered", name)
			}
			return err
		}
		for _, k := range []string{svc.ApprovalRunAs, svc.ApprovalSandbox} {
			a, err := tx.GetApproval(name, k)
			if err == nil {
				apps[k] = a
			} else if !errors.Is(err, ports.ErrNotFound) {
				return err
			}
		}
		return nil
	})
	return rec, apps, err
}

// privileged reports whether only admins may operate the service: anything
// that is not a plain managed ops service without exceptions.
func (m *Module) privileged(rec svc.Record, apps map[string]svc.Approval) bool {
	return !svc.Plain(rec, len(apps), m.Env.OpsUser, m.Env.OpsGroup)
}

func (m *Module) authorize(p authz.Principal, rec svc.Record, apps map[string]svc.Approval) error {
	if m.privileged(rec, apps) && !p.Admin {
		return kit.Denied("service %s has exceptions or is not a plain managed service; admin required", rec.Name)
	}
	return nil
}

// unchanged returns a Begin check that fails if the record moved.
func unchanged(rec svc.Record) func(ports.Tx) error {
	return func(tx ports.Tx) error {
		cur, err := tx.GetService(rec.Name)
		if err != nil {
			return err
		}
		if cur.Revision != rec.Revision {
			return kit.Conflict("service %s changed concurrently (revision %d, expected %d)", rec.Name, cur.Revision, rec.Revision)
		}
		return nil
	}
}

func (m *Module) opsIDs() (int, int, error) {
	u, err := m.Accounts.User(m.Env.OpsUser)
	if err != nil {
		return 0, 0, fmt.Errorf("ops user: %w", err)
	}
	g, err := m.Accounts.Group(m.Env.OpsGroup)
	if err != nil {
		return 0, 0, fmt.Errorf("ops group: %w", err)
	}
	return int(u.UID), int(g.GID), nil
}

// checkRunAs refuses identities that would make a service root-equivalent.
func (m *Module) checkRunAs(user, group string) error {
	if err := validate.UserName(user, "user"); err != nil {
		return err
	}
	if err := validate.UserName(group, "group"); err != nil {
		return err
	}
	if account.ReservedUsers[user] {
		return kit.Unsafe("user %s is reserved and cannot be a run-as identity", user)
	}
	if account.PrivilegedGroups[group] {
		return kit.Unsafe("group %s is privileged", group)
	}
	u, err := m.Accounts.User(user)
	if err != nil {
		return kit.NotFound("user %s does not exist", user)
	}
	if u.UID == 0 || u.GID == 0 {
		return kit.Unsafe("user %s has uid or primary gid 0", user)
	}
	g, err := m.Accounts.Group(group)
	if err != nil {
		return kit.NotFound("group %s does not exist", group)
	}
	if g.GID == 0 {
		return kit.Unsafe("group %s has gid 0", group)
	}
	groups, err := m.Accounts.GroupsOf(user)
	if err != nil {
		return err
	}
	for _, gn := range groups {
		if account.PrivilegedGroups[gn] {
			return kit.Unsafe("user %s is a member of privileged group %s", user, gn)
		}
	}
	return nil
}

func (m *Module) publish(ctx context.Context, kind, subject, data string) {
	if m.Env.Events != nil {
		m.Env.Events.Publish(ctx, kind, subject, data)
	}
}

func reserved(name string) bool { return name == "airctl" || strings.HasPrefix(name, "airctl-") }
