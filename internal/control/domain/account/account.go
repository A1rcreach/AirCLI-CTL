// Package account is the control plane's host-user capability view:
// facts from the node's daemon, origin from host_users records, and the
// eligibility rules for listing and direct management. Pure: no I/O.
package account

import (
	"path"
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Deny words of a user the view refuses.
const (
	DenyReserved = "reserved"
	DenyOps      = "ops"
	DenySystem   = "system"
	DenyNotLogin = "not_login"
	DenyNoHome   = "no_home"
)

// UserFact is one live host user as the node's daemon reports it.
type UserFact struct {
	Name      string
	UID       uint32
	GID       uint32
	Home      string
	Shell     string
	Groups    []string
	SudoGroup bool
	Sudoers   bool
}

// GroupFact is one live host group.
type GroupFact struct {
	Name    string
	GID     uint32
	Members []string
}

// Origin is the platform's creation record of a host user. Empty Kind
// means there is no host_users record.
type Origin struct {
	Kind string
}

// Layout names the node's reserved identities.
type Layout struct {
	OpsUser  string
	OpsGroup string
}

// UserView is the capability view of one host user.
type UserView struct {
	Name         string
	UID          uint32
	Kind         string
	Manageable   bool
	Login        bool
	Disabled     bool
	HasSudo      bool
	CanShell     bool
	CanSudo      bool
	CanKeys      bool
	CanJoinGroup bool
	Deny         string
	SudoDeny     string
	KeysDeny     string
	Shell        string
	Groups       []string
}

// GroupView is the capability view of one host group.
type GroupView struct {
	Name       string
	GID        uint32
	Manageable bool
	Members    []string
}

// Kind classifies a live user: a record's kind wins; otherwise LoginUID
// and membership of bots is bot; otherwise LoginUID is human; otherwise
// system.
func Kind(u UserFact, origin Origin) string {
	if origin.Kind != "" {
		return origin.Kind
	}
	if validate.LoginUID(u.UID) && slices.Contains(u.Groups, validate.BotsGroup) {
		return validate.KindBot
	}
	if validate.LoginUID(u.UID) {
		return validate.KindHuman
	}
	return validate.KindSystem
}

func reservedUser(name, ops string) string {
	if validate.ReservedUsers[name] {
		return DenyReserved
	}
	if name == ops {
		return DenyOps
	}
	return ""
}

// ViewUser builds the capability view of one live user.
func ViewUser(u UserFact, origin Origin, lay Layout) UserView {
	kind := Kind(u, origin)
	v := UserView{
		Name: u.Name, UID: u.UID, Kind: kind, Shell: u.Shell,
		Login: validate.LoginUID(u.UID), Disabled: validate.DisabledShell(u.Shell),
		HasSudo: u.SudoGroup || u.Sudoers, Groups: u.Groups,
	}
	if deny := reservedUser(u.Name, lay.OpsUser); deny != "" {
		v.Deny = deny
		return v
	}
	manageable := validate.LoginUID(u.UID) || origin.Kind == validate.KindSystem
	if !manageable {
		v.Deny = DenySystem
		return v
	}
	v.Manageable = true
	v.CanShell = v.Manageable && v.Login
	v.CanJoinGroup = v.Manageable && v.Login
	if v.Manageable && v.Login && validate.LoginShellPath(u.Shell) {
		v.CanSudo = true
	} else {
		v.SudoDeny = DenyNotLogin
	}
	if v.Manageable && v.Login && path.IsAbs(u.Home) {
		v.CanKeys = true
	} else if !path.IsAbs(u.Home) {
		v.KeysDeny = DenyNoHome
	} else {
		v.KeysDeny = DenyNotLogin
	}
	return v
}

// ListedUser reports whether u belongs on the user list: LoginUID live
// users, plus platform service accounts whose record kind is system.
// Reserved accounts, ops, and distribution system accounts stay off.
func ListedUser(u UserFact, origin Origin, lay Layout) bool {
	if reservedUser(u.Name, lay.OpsUser) != "" {
		return false
	}
	if origin.Kind == validate.KindSystem {
		return true
	}
	return validate.LoginUID(u.UID)
}

// ViewGroup builds the capability view of one live group. The sudo group
// is read-only: membership changes go through host_user.sudo.*.
func ViewGroup(g GroupFact, lay Layout) GroupView {
	v := GroupView{Name: g.Name, GID: g.GID, Members: g.Members}
	if g.Name == validate.SudoGroup || g.Name == lay.OpsGroup || validate.PrivilegedGroups[g.Name] {
		return v
	}
	v.Manageable = validate.LoginUID(g.GID)
	return v
}

// ListedGroup reports whether g belongs on the group list: LoginUID live
// groups, plus sudo and the ops group for read-only display.
func ListedGroup(g GroupFact, lay Layout) bool {
	if g.Name == validate.SudoGroup || g.Name == lay.OpsGroup {
		return true
	}
	return validate.LoginUID(g.GID)
}
