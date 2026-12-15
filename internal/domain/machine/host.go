package machine

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// The safety floor of the host account intents (host.*): whatever the
// control service sends, the host agent never touches a reserved account, a
// privileged group, its own ops identity or uid 0, never makes anyone a
// member of a privileged group other than sudo, and gives sudo only to
// ordinary login users.

// CheckHostUserName refuses a user name host intents may not change.
func CheckHostUserName(name, opsUser string) error {
	if err := validate.UserName(name, "user"); err != nil {
		return err
	}
	if validate.ReservedUsers[name] || validate.PrivilegedGroups[name] || name == opsUser {
		return fault.New(fault.SafetyCheck, "user %s is reserved", name)
	}
	return nil
}

// CheckHostGroupName refuses a group name host intents may not create or
// delete.
func CheckHostGroupName(name, opsGroup string) error {
	if err := validate.UserName(name, "group"); err != nil {
		return err
	}
	if validate.PrivilegedGroups[name] || validate.ReservedUsers[name] || name == opsGroup {
		return fault.New(fault.SafetyCheck, "group %s is reserved or privileged", name)
	}
	return nil
}

// CheckMemberGroup refuses a group whose membership host intents may not
// change: sudo is the one privileged group allowed (a sudo grant).
func CheckMemberGroup(name, opsGroup string) error {
	if name == validate.SudoGroup {
		return nil
	}
	return CheckHostGroupName(name, opsGroup)
}

// LoginUser reports whether u is an ordinary login account (uid
// 1000..59999).
func LoginUser(u account.User) bool { return u.UID >= 1000 && u.UID < 60000 }

// RemovableUser refuses deleting a live account that is neither an
// ordinary login account nor a service account airctl creates (system
// uid, no login shell, primary group of its own name).
func RemovableUser(u account.User, primary account.Group) error {
	if u.UID == 0 || u.GID == 0 {
		return fault.New(fault.SafetyCheck, "user %s has uid or primary gid 0", u.Name)
	}
	if LoginUser(u) {
		return nil
	}
	if u.UID < 1000 && u.Shell == validate.NoLoginShell && primary.Name == u.Name && primary.GID == u.GID {
		return nil
	}
	return fault.New(fault.SafetyCheck, "user %s (uid %d) is a system account", u.Name, u.UID)
}

// CheckCreatedUser verifies a user right after it was created as kind:
// its uid range and shell, and no privileged group.
func CheckCreatedUser(u account.User, kind string, groups []string) error {
	if kind == validate.KindSystem {
		if u.UID == 0 || u.UID >= 1000 || u.Shell != validate.NoLoginShell {
			return fault.New(fault.SafetyCheck, "created service account %s has uid %d shell %s", u.Name, u.UID, u.Shell)
		}
	} else if !LoginUser(u) || u.Shell != validate.LoginShell {
		return fault.New(fault.SafetyCheck, "created user %s has uid %d shell %s", u.Name, u.UID, u.Shell)
	}
	for _, g := range groups {
		if validate.PrivilegedGroups[g] {
			return fault.New(fault.SafetyCheck, "created user %s landed in privileged group %s", u.Name, g)
		}
	}
	return nil
}
