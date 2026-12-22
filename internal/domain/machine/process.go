package machine

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// Proc is what decides whether a live process can be adopted: its place
// in the tree, its program and cgroup, and its age.
type Proc struct {
	PID, PPID uint32
	Comm      string // stat's command name
	Exe       string // "" for a kernel thread
	Unit      string // the unit of its cgroup ("" = none)
	Cgroup    string
	Age       time.Duration
}

// MinProcessAge is how long a process must have run to be offered:
// a younger one may still be a command that ends by itself.
const MinProcessAge = 60 * time.Second

// interactive are programs a person runs in a session; they are never
// offered (a shell, an editor, a pager, a terminal multiplexer, a login).
var interactive = map[string]bool{
	"bash": true, "sh": true, "dash": true, "zsh": true, "fish": true, "ksh": true, "tcsh": true, "csh": true,
	"vi": true, "vim": true, "nvim": true, "nano": true, "emacs": true, "less": true, "more": true, "man": true,
	"top": true, "htop": true, "watch": true, "ssh": true, "sshd": true, "sudo": true, "su": true, "login": true,
	"agetty": true, "tmux": true, "tmux: server": true, "tmux: client": true, "screen": true, "SCREEN": true,
	"mosh-server": true, "(sd-pam)": true, "systemd": true,
}

// supervisor names the process manager comm is, or "".
func supervisor(comm string) string {
	switch {
	case comm == "supervisord", comm == "runsv", comm == "runsvdir", comm == "forever":
		return comm
	case strings.HasPrefix(comm, "PM2 "):
		return "pm2"
	}
	return ""
}

// inSession reports whether a cgroup holds no system service: no unit at
// all, a login session scope, or anything under user.slice. A process of
// a system unit belongs to that unit (adopt the unit), one of a
// container's scope to its container.
func inSession(p Proc) bool {
	return p.Unit == "" || (strings.HasPrefix(p.Unit, "session-") && strings.HasSuffix(p.Unit, ".scope")) ||
		strings.Contains(p.Cgroup, "/user.slice/")
}

// eligible: a process that may head or belong to an adoptable tree (a
// process manager never does: the processes under it are its own).
func eligible(p Proc) bool {
	return p.Exe != "" && inSession(p) && !interactive[p.Comm] && supervisor(p.Comm) == ""
}

// Reason is why a process cannot be adopted: a result.candidate.blocked.*
// catalog key and its placeholders. An empty Key means it can.
type Reason struct {
	Key  string
	Args map[string]string
}

// ProcessCandidate is one adoptable tree: its root, the root's
// descendants (stopped with it) and why it cannot be adopted (empty Key = it can).
type ProcessCandidate struct {
	PID     uint32
	Tree    []uint32
	Blocked Reason
}

// ProcessCandidates lists the trees ps holds that could be adopted: the
// eligible processes old enough whose parent is not itself eligible
// (a child goes with its parent). A tree under a process manager is
// listed but blocked.
func ProcessCandidates(ps []Proc) []ProcessCandidate {
	by := index(ps)
	var out []ProcessCandidate
	for _, p := range ps {
		if !eligible(p) || p.Age < MinProcessAge {
			continue
		}
		if parent, ok := by[p.PPID]; ok && eligible(parent) {
			continue
		}
		out = append(out, ProcessCandidate{PID: p.PID, Tree: tree(ps, p.PID), Blocked: managedBy(by, p)})
	}
	return out
}

// ProcessBlocked says why pid cannot be adopted now (empty Key = it can).
func ProcessBlocked(ps []Proc, pid uint32) Reason {
	by := index(ps)
	p, ok := by[pid]
	switch {
	case !ok:
		return Reason{Key: "result.candidate.blocked.process_missing", Args: map[string]string{"pid": fmt.Sprint(pid)}}
	case p.Exe == "":
		return Reason{Key: "result.candidate.blocked.kernel"}
	case !inSession(p):
		return Reason{Key: "result.candidate.blocked.unit", Args: map[string]string{"unit": p.Unit}}
	case interactive[p.Comm]:
		return Reason{Key: "result.candidate.blocked.interactive", Args: map[string]string{"comm": p.Comm}}
	case supervisor(p.Comm) != "":
		return Reason{Key: "result.candidate.blocked.manager", Args: map[string]string{"comm": p.Comm}}
	case p.Age < MinProcessAge:
		n := int64(MinProcessAge / time.Second)
		if n == 0 {
			n = 1
		}
		return Reason{Key: "result.candidate.blocked.young", Args: map[string]string{"age": fmt.Sprint(n)}}
	}
	if parent, ok := by[p.PPID]; ok && eligible(parent) {
		return Reason{Key: "result.candidate.blocked.tree", Args: map[string]string{"pid": fmt.Sprint(parent.PID)}}
	}
	return managedBy(by, p)
}

// ProcessTree is the descendants of pid, sorted.
func ProcessTree(ps []Proc, pid uint32) []uint32 { return tree(ps, pid) }

func index(ps []Proc) map[uint32]Proc {
	by := make(map[uint32]Proc, len(ps))
	for _, p := range ps {
		by[p.PID] = p
	}
	return by
}

func managedBy(by map[uint32]Proc, p Proc) Reason {
	for seen, q := 0, p; seen < 64; seen++ {
		parent, ok := by[q.PPID]
		if !ok || parent.PID == q.PID {
			return Reason{}
		}
		if s := supervisor(parent.Comm); s != "" {
			return Reason{Key: "result.candidate.blocked.managed", Args: map[string]string{"manager": s}}
		}
		q = parent
	}
	return Reason{}
}

func tree(ps []Proc, root uint32) []uint32 {
	kids := map[uint32][]uint32{}
	for _, p := range ps {
		if p.PID != p.PPID {
			kids[p.PPID] = append(kids[p.PPID], p.PID)
		}
	}
	var out []uint32
	queue := slices.Clone(kids[root])
	for len(queue) > 0 && len(out) < 4096 {
		pid := queue[0]
		queue = queue[1:]
		out = append(out, pid)
		queue = append(queue, kids[pid]...)
	}
	slices.Sort(out)
	return out
}
