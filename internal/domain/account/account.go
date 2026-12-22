// Package account holds the resolved Linux accounts and groups and the
// run-as rule (the naming rules are in internal/validate).
package account

import (
	"fmt"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// User is a resolved account.
type User struct {
	Name  string
	UID   uint32
	GID   uint32
	Home  string
	Shell string
}

// Group is a resolved group.
type Group struct {
	Name    string
	GID     uint32
	Members []string
}

// IsDisabled reports whether the shell denies login.
func (u User) IsDisabled() bool {
	switch u.Shell {
	case "/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false":
		return true
	}
	return false
}

// Directory is what CheckRunAs looks up (module.Accounts adapts spi.Directory to it).
type Directory interface {
	User(name string) (User, error)
	Group(name string) (Group, error)
	GroupsOf(user string) ([]string, error)
}

// CheckRunAs refuses identities that would make a service root-equivalent:
// reserved users, uid or gid 0, and privileged groups (primary or
// supplementary).
func CheckRunAs(dir Directory, user, group string) error {
	if err := validate.UserName(user, "user"); err != nil {
		return err
	}
	if err := validate.UserName(group, "group"); err != nil {
		return err
	}
	if validate.ReservedUsers[user] {
		return fault.User(fault.SafetyCheck, "err.detail.identity.user_reserved_run_identity", map[string]string{"user": fmt.Sprint(user)}, "user %s is reserved and cannot be a run-as identity", user)
	}
	if validate.PrivilegedGroups[group] {
		return fault.User(fault.SafetyCheck, "err.detail.identity.group_is_privileged", map[string]string{"group": fmt.Sprint(group)}, "group %s is privileged", group)
	}
	u, err := dir.User(user)
	if err != nil {
		return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "user", "name": fmt.Sprint(user)}, "user %s does not exist", user)
	}
	if u.UID == 0 || u.GID == 0 {
		return fault.User(fault.SafetyCheck, "err.detail.host.user_uid_primary_gid_0", map[string]string{"user": fmt.Sprint(user)}, "user %s has uid or primary gid 0", user)
	}
	g, err := dir.Group(group)
	if err != nil {
		return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "group", "name": fmt.Sprint(group)}, "group %s does not exist", group)
	}
	if g.GID == 0 {
		return fault.User(fault.SafetyCheck, "err.detail.identity.group_has_gid_0", map[string]string{"group": fmt.Sprint(group)}, "group %s has gid 0", group)
	}
	groups, err := dir.GroupsOf(user)
	if err != nil {
		return err
	}
	for _, gn := range groups {
		if validate.PrivilegedGroups[gn] {
			return fault.User(fault.SafetyCheck, "err.detail.identity.user_member_privileged_group", map[string]string{"user": fmt.Sprint(user), "group": fmt.Sprint(gn)}, "user %s is a member of privileged group %s", user, gn)
		}
	}
	return nil
}
