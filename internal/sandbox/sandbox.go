// Package sandbox confines a program the control service runs as its child
// (the gateway program): a Policy says only what the program needs —
// what it may execute, read and write, and whether it may bind a TCP
// port — and nothing of how that is enforced. Landlock enforces it now:
// Enter sets no_new_privs, restricts the calling thread to the policy
// and execs the program, so the program and everything it starts run
// confined. A kernel without Landlock fails closed: Enter refuses and
// the program never runs. Another enforcement (a transient unit with
// DynamicUser, a user namespace) replaces Enter without changing the
// policy its callers write.
package sandbox

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/execx"
)

// Policy is everything a confined program may touch; the rest of the
// file system is denied.
type Policy struct {
	// Exec are files or trees it may execute (and read).
	Exec []string `json:"exec,omitempty"`
	// Read are trees it may read.
	Read []string `json:"read,omitempty"`
	// Write are trees it may read, write, create and remove files and
	// sockets in.
	Write []string `json:"write,omitempty"`
	// BindTCP lets it bind TCP ports; false: none (its listeners are
	// inherited).
	BindTCP bool `json:"bind_tcp,omitempty"`
}

// Check holds every path to an absolute clean path.
func (p Policy) Check() error {
	for _, list := range [][]string{p.Exec, p.Read, p.Write} {
		for _, f := range list {
			if !path.IsAbs(f) || path.Clean(f) != f {
				return fault.User(fault.Invalid, "err.detail.host.sandbox_policy_absolute_clean_path", map[string]string{"name": fmt.Sprint(f)}, "sandbox policy: %q is not an absolute clean path", f)
			}
		}
	}
	return nil
}

// ParsePolicy strictly decodes a policy (sandbox-exec's --policy).
func ParsePolicy(b []byte) (Policy, error) {
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, fault.User(fault.Invalid, "err.detail.host.sandbox_policy", nil, "sandbox policy: %v", err)
	}
	return p, p.Check()
}

// rulesetAttr is struct landlock_ruleset_attr as of ABI 6; the size
// passed to the kernel is the part the running ABI knows.
type rulesetAttr struct {
	fs, net, scoped uint64
}

// ABI is the Landlock ABI version of the running kernel (0: none, or
// disabled at boot).
func ABI() int {
	v, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if e != 0 {
		return 0
	}
	return int(v)
}

const (
	fileRights = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_TRUNCATE | unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	readRights  = unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR
	execRights  = readRights | unix.LANDLOCK_ACCESS_FS_EXECUTE
	writeRights = readRights | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_REMOVE_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_MAKE_DIR | unix.LANDLOCK_ACCESS_FS_MAKE_REG | unix.LANDLOCK_ACCESS_FS_MAKE_SOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_FIFO | unix.LANDLOCK_ACCESS_FS_MAKE_SYM | unix.LANDLOCK_ACCESS_FS_REFER | unix.LANDLOCK_ACCESS_FS_TRUNCATE
)

// handled is what a ruleset of abi restricts: every file system right
// the ABI knows; TCP binds (ABI 4) unless the policy allows them; signals
// and abstract unix sockets leaving the domain (ABI 6). It returns the
// attribute and the size the ABI knows.
func handled(abi int, p Policy) (rulesetAttr, uintptr) {
	a := rulesetAttr{fs: 1<<13 - 1} // ABI 1: EXECUTE … MAKE_SYM
	size := uintptr(8)
	if abi >= 2 {
		a.fs |= unix.LANDLOCK_ACCESS_FS_REFER
	}
	if abi >= 3 {
		a.fs |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	if abi >= 4 {
		size = 16
		if !p.BindTCP {
			a.net = unix.LANDLOCK_ACCESS_NET_BIND_TCP
		}
	}
	if abi >= 5 {
		a.fs |= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	}
	if abi >= 6 {
		size = 24
		a.scoped = unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL
	}
	return a, size
}

// Enter confines the calling process to p and execs argv with env in
// its place; it returns only on failure, and then nothing was run. The
// thread is locked: no_new_privs and the Landlock domain belong to the
// thread that execs.
func Enter(p Policy, argv, env []string) error {
	if err := p.Check(); err != nil {
		return err
	}
	runtime.LockOSThread()
	abi := ABI()
	if abi < 1 {
		return fault.User(fault.Unsupported, "err.detail.host.sandbox_kernel_landlock_disabled_refusing_run", map[string]string{"run": fmt.Sprint(argv)}, "sandbox: the kernel has no Landlock (or it is disabled): refusing to run %v unconfined", argv)
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("sandbox: no_new_privs: %w", err)
	}
	attr, size := handled(abi, p)
	fd, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), size, 0)
	if e != 0 {
		return fmt.Errorf("sandbox: landlock_create_ruleset (ABI %d): %w", abi, e)
	}
	defer unix.Close(int(fd))
	for _, r := range []struct {
		paths  []string
		rights uint64
	}{{p.Exec, execRights}, {p.Read, readRights}, {p.Write, writeRights}} {
		for _, f := range r.paths {
			if err := allow(int(fd), f, r.rights&attr.fs); err != nil {
				return err
			}
		}
	}
	if _, _, e := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0); e != 0 {
		return fmt.Errorf("sandbox: landlock_restrict_self: %w", e)
	}
	return execx.Replace(argv, env)
}

// allow adds the rule that grants rights beneath f (a file gets the file
// rights among them only).
func allow(ruleset int, f string, rights uint64) error {
	pfd, err := unix.Open(f, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("sandbox: %s: %w", f, err)
	}
	defer unix.Close(pfd)
	var st unix.Stat_t
	if err := unix.Fstat(pfd, &st); err != nil {
		return fmt.Errorf("sandbox: %s: %w", f, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		rights &= fileRights
	}
	rule := unix.LandlockPathBeneathAttr{Allowed_access: rights, Parent_fd: int32(pfd)}
	if _, _, e := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(ruleset), unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&rule)), 0, 0, 0); e != 0 {
		return fmt.Errorf("sandbox: landlock_add_rule %s: %w", f, e)
	}
	return nil
}
