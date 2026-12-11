// Package account holds pure rules about Linux accounts and groups.
package account

// Kinds of airctl-created users.
const (
	KindHuman = "human"
	KindBot   = "bot"
	// KindSystem is a service account: system uid, own primary group,
	// no login shell, no home; it never logs in and never gets sudo.
	KindSystem = "system"
)

// BotsGroup is the group every bot user joins.
const BotsGroup = "bots"

// PrivilegedGroups are root-equivalent (or near) groups: nobody is ever
// added to them through airctl, and no service may run with them.
var PrivilegedGroups = map[string]bool{
	"root": true, "sudo": true, "admin": true, "wheel": true, "adm": true,
	"docker": true, "lxd": true, "disk": true, "shadow": true, "kmem": true,
	"tty": true, "systemd-journal": true, "libvirt": true, "kvm": true,
	"sys": true, "staff": true, "src": true, "input": true, "video": true,
}

// ReservedUsers can never be the run-as identity of an exception service
// and can never be created/deleted through airctl.
var ReservedUsers = map[string]bool{
	"root": true, "ubuntu": true, "opc": true, "daemon": true, "bin": true,
	"sys": true, "sync": true, "nobody": true, "messagebus": true,
	"systemd-network": true, "systemd-resolve": true, "sshd": true,
}

// LoginShell and NoLoginShell are the shells airctl sets.
const (
	LoginShell   = "/bin/bash"
	NoLoginShell = "/usr/sbin/nologin"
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

// Record is airctl's own knowledge of a user it created.
type Record struct {
	Name      string
	Kind      string
	CreatedAt int64
}

// IsDisabled reports whether the shell denies login.
func (u User) IsDisabled() bool {
	switch u.Shell {
	case "/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false":
		return true
	}
	return false
}
