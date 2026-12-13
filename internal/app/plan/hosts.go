package plan

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Hosts is the machine module of host accounts: host.user.ensure,
// host.user.remove, host.group.ensure, host.group.remove,
// host.group.member and host.sudoers.put. Each step records its undo
// before acting; removing a user (with its home) or a group cannot be
// undone, so those intents are irreversible: a plan holds such a step
// alone, and recovery commits it when the account is already gone.
type Hosts struct {
	Directory spi.Directory
	Users     spi.UserAdmin
	Groups    spi.GroupAdmin
	Sudoers   spi.Sudoers
	OpsUser   string
	OpsGroup  string
	// CTLUser may join GatewayGroup although it is a system account: the
	// CTL service reaches the gateway's admin socket through that group.
	CTLUser      string
	GatewayGroup string
}

// Undo kinds of the host machine module.
const (
	undoHostUserDelete   = "plan.host.user-delete"   // payload: user name
	undoHostUserShell    = "plan.host.user-shell"    // payload: hostShell
	undoHostGroupDelete  = "plan.host.group-delete"  // payload: group name
	undoHostMemberRemove = "plan.host.member-remove" // payload: membership
	undoHostMemberAdd    = "plan.host.member-add"    // payload: membership
)

type membership struct {
	Group string `json:"group"`
	User  string `json:"user"`
}

type hostShell struct {
	User  string `json:"user"`
	Shell string `json:"shell"`
}

// Intents names the intents the module performs.
func (h *Hosts) Intents() []api.Intent {
	return []api.Intent{api.IntentHostUserEnsure, api.IntentHostUserRemove, api.IntentHostGroupEnsure, api.IntentHostGroupRemove,
		api.IntentHostGroupMember, api.IntentHostSudoersPut}
}

// Irreversible names the intents that cannot be undone.
func (h *Hosts) Irreversible(i api.Intent) bool {
	return i == api.IntentHostUserRemove || i == api.IntentHostGroupRemove
}

// Done reports whether an irreversible step already took effect.
func (h *Hosts) Done(_ context.Context, s api.Step) (bool, error) {
	var err error
	if s.Intent == api.IntentHostUserRemove {
		_, err = h.Directory.User(s.Target)
	} else {
		_, err = h.Directory.Group(s.Target)
	}
	if errors.Is(err, fault.NotFound) {
		return true, nil
	}
	return false, err
}

// Check is the safety floor of a host step (names only; the live account
// is checked when the step runs).
func (h *Hosts) Check(s api.Step) error {
	if s.Expect != "" {
		return fmt.Errorf("a host step carries no expect")
	}
	switch s.Intent {
	case api.IntentHostUserEnsure:
		var p api.HostUser
		if err := decodeStrict(s.Payload, &p); err != nil {
			return fmt.Errorf("host.user.ensure: %w", err)
		}
		if !validate.UserKind(p.Kind) {
			return fmt.Errorf("host.user.ensure: unknown kind %q", p.Kind)
		}
		if p.Shell != "" && p.Shell != validate.LoginShell && p.Shell != validate.NoLoginShell {
			return fmt.Errorf("host.user.ensure: shell %q is not one airctl sets", p.Shell)
		}
		if p.Kind == validate.KindSystem && p.Shell == validate.LoginShell {
			return fmt.Errorf("host.user.ensure: a service account never logs in")
		}
		return machine.CheckHostUserName(s.Target, h.OpsUser)
	case api.IntentHostUserRemove:
		if len(s.Payload) > 0 {
			return fmt.Errorf("host.user.remove carries no payload")
		}
		return machine.CheckHostUserName(s.Target, h.OpsUser)
	case api.IntentHostGroupEnsure, api.IntentHostGroupRemove:
		if len(s.Payload) > 0 {
			return fmt.Errorf("%s carries no payload", s.Intent)
		}
		return machine.CheckHostGroupName(s.Target, h.OpsGroup)
	case api.IntentHostGroupMember:
		var p api.HostMember
		if err := decodeStrict(s.Payload, &p); err != nil {
			return fmt.Errorf("host.group.member: %w", err)
		}
		if err := validate.UserName(p.User, "user"); err != nil {
			return err
		}
		if validate.ReservedUsers[p.User] {
			return fault.New(fault.Unsafe, "user %s is reserved", p.User)
		}
		return machine.CheckMemberGroup(s.Target, h.OpsGroup)
	default:
		var p api.HostSudoers
		if err := decodeStrict(s.Payload, &p); err != nil {
			return fmt.Errorf("host.sudoers.put: %w", err)
		}
		return machine.CheckHostUserName(s.Target, h.OpsUser)
	}
}

// Run records the undo, then acts.
func (h *Hosts) Run(ctx context.Context, op *journal.Op, s api.Step) ([]machine.Owned, error) {
	switch s.Intent {
	case api.IntentHostUserEnsure:
		var p api.HostUser
		if err := decodeStrict(s.Payload, &p); err != nil {
			return nil, err
		}
		return nil, h.ensureUser(ctx, op, s.Target, p)
	case api.IntentHostUserRemove:
		return nil, h.removeUser(ctx, s.Target)
	case api.IntentHostGroupEnsure:
		return nil, h.ensureGroup(ctx, op, s.Target)
	case api.IntentHostGroupRemove:
		return nil, h.removeGroup(ctx, s.Target)
	case api.IntentHostGroupMember:
		var p api.HostMember
		if err := decodeStrict(s.Payload, &p); err != nil {
			return nil, err
		}
		return nil, h.member(ctx, op, s.Target, p)
	default:
		var p api.HostSudoers
		if err := decodeStrict(s.Payload, &p); err != nil {
			return nil, err
		}
		return nil, h.sudoers(ctx, op, s.Target, p.Present)
	}
}

func (h *Hosts) ensureUser(ctx context.Context, op *journal.Op, name string, p api.HostUser) error {
	u, err := h.Directory.User(name)
	switch {
	case errors.Is(err, fault.NotFound):
		if _, err := h.Directory.Group(name); err == nil {
			return fault.New(fault.Conflict, "a group named %s already exists", name)
		}
		if err := op.Undo(ctx, journal.NewStep(undoHostUserDelete, name)); err != nil {
			return err
		}
		create := h.Users.CreateUser
		if p.Kind == validate.KindSystem {
			create = h.Users.CreateSystemUser
		}
		if err := create(ctx, name); err != nil {
			return err
		}
		if u, err = h.Directory.User(name); err != nil {
			return err
		}
		groups, err := h.Directory.GroupsOf(name)
		if err != nil {
			return err
		}
		if err := machine.CheckCreatedUser(account.User(u), p.Kind, groups); err != nil {
			return err
		}
	case err != nil:
		return err
	}
	if p.Shell == "" || u.Shell == p.Shell {
		return nil
	}
	if !machine.LoginUser(account.User(u)) {
		return fault.New(fault.Unsafe, "user %s (uid %d) is not a login account", name, u.UID)
	}
	if err := op.Undo(ctx, journal.NewStep(undoHostUserShell, hostShell{name, u.Shell})); err != nil {
		return err
	}
	return h.Users.SetShell(ctx, name, p.Shell)
}

func (h *Hosts) removeUser(ctx context.Context, name string) error {
	u, err := h.Directory.User(name)
	if errors.Is(err, fault.NotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	primary, _ := h.Directory.Group(name)
	if err := machine.RemovableUser(account.User(u), account.Group(primary)); err != nil {
		return err
	}
	if h.isMember(validate.SudoGroup, name) {
		return fault.New(fault.Conflict, "user %s has sudo; revoke it first", name)
	}
	if err := h.Users.DeleteUser(ctx, name); err != nil {
		return err
	}
	if _, err := h.Directory.User(name); err == nil {
		return fmt.Errorf("user %s still exists after userdel", name)
	}
	return nil
}

func (h *Hosts) ensureGroup(ctx context.Context, op *journal.Op, name string) error {
	if _, err := h.Directory.Group(name); err == nil {
		return nil
	} else if !errors.Is(err, fault.NotFound) {
		return err
	}
	if err := op.Undo(ctx, journal.NewStep(undoHostGroupDelete, name)); err != nil {
		return err
	}
	return h.Groups.CreateGroup(ctx, name)
}

func (h *Hosts) removeGroup(ctx context.Context, name string) error {
	g, err := h.Directory.Group(name)
	if errors.Is(err, fault.NotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if g.GID < 1000 || g.GID >= 60000 {
		return fault.New(fault.Unsafe, "group %s (gid %d) is a system group", name, g.GID)
	}
	users, err := h.Directory.Users()
	if err != nil {
		return err
	}
	for _, u := range users {
		if u.GID == g.GID {
			return fault.New(fault.Conflict, "group %s is the primary group of %s", name, u.Name)
		}
	}
	return h.Groups.DeleteGroup(ctx, name)
}

func (h *Hosts) member(ctx context.Context, op *journal.Op, group string, p api.HostMember) error {
	u, err := h.Directory.User(p.User)
	if err != nil {
		return fault.New(fault.NotFound, "user %s does not exist", p.User)
	}
	if !machine.LoginUser(account.User(u)) && !(p.User == h.OpsUser && group != validate.SudoGroup) && !h.gatewayMember(group, p.User) {
		return fault.New(fault.Unsafe, "user %s (uid %d) is not a login account", p.User, u.UID)
	}
	if group == validate.SudoGroup && p.Present && u.Shell != validate.LoginShell {
		return fault.New(fault.Unsafe, "user %s cannot log in; no sudo", p.User)
	}
	if h.isMember(group, p.User) == p.Present {
		return nil
	}
	ms := membership{group, p.User}
	if p.Present {
		if err := op.Undo(ctx, journal.NewStep(undoHostMemberRemove, ms)); err != nil {
			return err
		}
		return h.Groups.AddMember(ctx, group, p.User)
	}
	if err := op.Undo(ctx, journal.NewStep(undoHostMemberAdd, ms)); err != nil {
		return err
	}
	return h.Groups.RemoveMember(ctx, group, p.User)
}

func (h *Hosts) sudoers(ctx context.Context, op *journal.Op, name string, present bool) error {
	if present {
		u, err := h.Directory.User(name)
		if err != nil {
			return fault.New(fault.NotFound, "user %s does not exist", name)
		}
		if !machine.LoginUser(account.User(u)) || u.Shell != validate.LoginShell {
			return fault.New(fault.Unsafe, "user %s is not a login account; no sudo", name)
		}
	}
	restore, err := op.BackupFile(h.Sudoers.SudoersPath(name))
	if err != nil {
		return err
	}
	if err := op.Undo(ctx, restore); err != nil {
		return err
	}
	if present {
		return h.Sudoers.WriteSudoers(ctx, name, []byte(name+" ALL=(ALL) NOPASSWD:ALL\n"))
	}
	return h.Sudoers.RemoveSudoers(name)
}

func (h *Hosts) isMember(group, user string) bool {
	g, err := h.Directory.Group(group)
	return err == nil && slices.Contains(g.Members, user)
}

// RegisterCompensators registers the host undo kinds. Each checks the
// live state first, so running it twice is harmless.
func (h *Hosts) RegisterCompensators(j *journal.Journal) {
	journal.Compensate(j, undoHostUserDelete, func(ctx context.Context, name string) error {
		if _, err := h.Directory.User(name); errors.Is(err, fault.NotFound) {
			return nil
		}
		return h.Users.DeleteUser(ctx, name)
	})
	journal.Compensate(j, undoHostUserShell, func(ctx context.Context, u hostShell) error {
		return h.Users.SetShell(ctx, u.User, u.Shell)
	})
	journal.Compensate(j, undoHostGroupDelete, func(ctx context.Context, name string) error {
		if _, err := h.Directory.Group(name); errors.Is(err, fault.NotFound) {
			return nil
		}
		return h.Groups.DeleteGroup(ctx, name)
	})
	journal.Compensate(j, undoHostMemberRemove, func(ctx context.Context, ms membership) error {
		if !h.isMember(ms.Group, ms.User) {
			return nil
		}
		return h.Groups.RemoveMember(ctx, ms.Group, ms.User)
	})
	journal.Compensate(j, undoHostMemberAdd, func(ctx context.Context, ms membership) error {
		if h.isMember(ms.Group, ms.User) {
			return nil
		}
		return h.Groups.AddMember(ctx, ms.Group, ms.User)
	})
}

// gatewayMember reports whether user is the CTL service account and group
// the gateway's group from the daemon configuration.
func (h *Hosts) gatewayMember(group, user string) bool {
	return h.GatewayGroup != "" && group == h.GatewayGroup && h.CTLUser != "" && user == h.CTLUser
}
