// Package identity resolves kernel credentials into principals and owns the
// admin policy (whoami, policy.show, policy.set_admin_groups).
package identity

import (
	"context"
	"fmt"
	"sort"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/kit"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/ports"
	"github.com/A1rcreach/AirCLI-CTL/internal/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
)

// Module is the identity use-case module.
type Module struct {
	Store    ports.Store
	Accounts ports.Accounts
	Journal  *journal.Journal
}

// Resolve maps uid/gid/pid to a principal using /etc/passwd, /etc/group
// and the stored admin policy. Unknown uids are rejected.
func (m *Module) Resolve(ctx context.Context, uid, gid uint32, pid int32) (authz.Principal, error) {
	p := authz.Principal{UID: uid, GID: gid, PID: pid}
	if uid == 0 {
		p.User = "root"
	}
	u, err := m.Accounts.UserByUID(uid)
	if err != nil {
		if uid != 0 {
			return p, fmt.Errorf("uid %d has no account: %w", uid, err)
		}
	} else {
		p.User = u.Name
	}
	if p.User != "" {
		groups, err := m.Accounts.GroupsOf(p.User)
		if err != nil {
			return p, err
		}
		p.Groups = groups
	}
	var pol ports.Policy
	if err := m.Store.Read(ctx, func(tx ports.Tx) error {
		var err error
		pol, err = tx.GetPolicy()
		return err
	}); err != nil {
		return p, err
	}
	p.Admin = authz.IsAdmin(uid, p.User, p.Groups, pol.AdminUsers, pol.AdminGroups)
	return p, nil
}

// Handlers returns the module's operations.
func (m *Module) Handlers() kit.Handlers {
	return kit.Handlers{
		api.OpWhoami:               m.whoami,
		api.OpPolicyShow:           m.policyShow,
		api.OpPolicySetAdminGroups: m.policySet,
	}
}

// Recoverers returns journal recoverers for the module's write types.
func (m *Module) Recoverers() map[string]journal.Recoverer {
	return map[string]journal.Recoverer{string(api.OpPolicySetAdminGroups): {}}
}

func (m *Module) whoami(c *kit.Call) (any, error) {
	return api.WhoamiResult{UID: c.P.UID, User: c.P.User, Groups: c.P.Groups, Role: c.P.Role()}, nil
}

func (m *Module) policyShow(c *kit.Call) (any, error) {
	var pol ports.Policy
	err := m.Store.Read(c.Ctx, func(tx ports.Tx) error {
		var err error
		pol, err = tx.GetPolicy()
		return err
	})
	return api.PolicyResult{AdminGroups: pol.AdminGroups, AdminUsers: pol.AdminUsers}, err
}

func (m *Module) policySet(c *kit.Call) (any, error) {
	p := c.Params.(*api.PolicyGroupsParams)
	if len(p.Groups) == 0 || len(p.Groups) > 16 {
		return nil, kit.Invalid("1..16 groups required")
	}
	seen := map[string]bool{}
	var groups []string
	for _, g := range p.Groups {
		if err := validate.UserName(g, "group"); err != nil {
			return nil, err
		}
		if _, err := m.Accounts.Group(g); err != nil {
			return nil, kit.NotFound("group %s does not exist", g)
		}
		if !seen[g] {
			seen[g] = true
			groups = append(groups, g)
		}
	}
	sort.Strings(groups)
	// An admin must not lock themselves (and everyone but root) out.
	if c.P.UID != 0 && !authz.IsAdmin(c.P.UID, c.P.User, c.P.Groups, nil, groups) {
		var pol ports.Policy
		_ = m.Store.Read(c.Ctx, func(tx ports.Tx) error { var err error; pol, err = tx.GetPolicy(); return err })
		if !authz.IsAdmin(c.P.UID, c.P.User, c.P.Groups, pol.AdminUsers, groups) {
			return nil, kit.Conflict("the new admin groups would remove your own admin role")
		}
	}
	for _, g := range groups {
		if account.ReservedUsers[g] && g != "root" {
			return nil, kit.Invalid("group %s cannot be an admin group", g)
		}
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpPolicySetAdminGroups), "policy", c.P.UID, groups, nil)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	if err := op.Commit(c.Ctx, func(tx ports.Tx) error {
		pol, err := tx.GetPolicy()
		if err != nil {
			return err
		}
		pol.AdminGroups = groups
		return tx.SetPolicy(pol)
	}); err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	return api.OpResult{OpID: op.ID(), Message: "admin groups set"}, nil
}
