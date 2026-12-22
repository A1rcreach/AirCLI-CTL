package validate

// The naming rules of host accounts, shared by the control service (its
// early checks) and the host agent (its safety floor).

// Kinds of airctl-created users.
const (
	KindHuman = "human"
	KindBot   = "bot"
	// KindSystem is a service account: system uid, own primary group,
	// no login shell, no home; it never logs in and never gets sudo.
	KindSystem = "system"
)

// UserKind reports whether k is a user kind.
func UserKind(k string) bool { return k == KindHuman || k == KindBot || k == KindSystem }

// BotsGroup is the group every bot user joins.
const BotsGroup = "bots"

// SudoGroup is the group a sudo grant adds.
const SudoGroup = "sudo"

// PrivilegedGroups are root-equivalent (or near) groups: nobody is ever
// added to them through airctl (sudo only with a sudo grant), and no
// service may run with them.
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

// LoginUID reports whether uid (or gid) is an ordinary login identity:
// 1000..59999.
func LoginUID(uid uint32) bool { return uid >= 1000 && uid <= 59999 }

// DisabledShell reports whether shell is one of the four nologin/false
// paths that deny login.
func DisabledShell(shell string) bool {
	switch shell {
	case "/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false":
		return true
	}
	return false
}

// LoginShellPath reports whether shell can log in and is not a disabled
// shell.
func LoginShellPath(shell string) bool {
	return shell != "" && !DisabledShell(shell)
}
