// Package procfs is the /proc primitive: it reads process identities and
// TCP listening sockets with their owning processes. Read-only; it never
// signals or ptraces anything. It knows nothing about ports (L2); the
// adapter/procs package translates its results.
package procfs

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ErrNoProcess reports a pid that does not exist.
var ErrNoProcess = errors.New("no such process")

// ProcessInfo is a live process.
type ProcessInfo struct {
	PID  uint32
	PPID uint32
	// Start is the start time in clock ticks after boot (stat field 22):
	// with PID it names one process, a later one reusing the PID differs.
	Start  uint64
	Age    time.Duration // since Start
	Comm   string        // the command name (stat field 2)
	UID    uint32        // real uid
	GID    uint32        // real gid
	Cgroup string        // its unified cgroup path
	Unit   string        // systemd unit of its cgroup ("" = none)
	Exe    string        // resolved executable path (Processes only; "" if unreadable)
}

// ClockTicks is USER_HZ, the unit of stat's start time (100 on every
// Linux architecture airctl runs on).
const ClockTicks = 100

// Listener is one listening TCP socket and a process holding it (one
// entry per holder; PID 0 when no holder was found).
type Listener struct {
	Port   int
	UID    uint32 // socket owner
	PID    uint32
	Unit   string
	Cgroup string // unified cgroup path of the holding process ("" = none)
	Comm   string // command name (/proc/<pid>/stat field 2; "" = none)
}

// Proc reads a proc filesystem mounted at Root ("" = /proc).
type Proc struct{ Root string }

func (p *Proc) root() string {
	if p.Root == "" {
		return "/proc"
	}
	return p.Root
}

type sock struct {
	port  int
	uid   uint32
	inode string
}

// sockets parses LISTEN rows of net/tcp and net/tcp6. Missing net/tcp6 alone
// is allowed (IPv4-only kernels); any other open/read error or both files
// missing returns an error.
func (p *Proc) sockets() ([]sock, error) {
	var out []sock
	opened := 0
	for _, f := range []string{"net/tcp", "net/tcp6"} {
		fh, err := os.Open(path.Join(p.root(), f))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && f == "net/tcp6" && opened > 0 {
				continue
			}
			if errors.Is(err, os.ErrNotExist) && f == "net/tcp" {
				// Defer failing if net/tcp6 exists.
				continue
			}
			return nil, fmt.Errorf("read %s: %w", f, err)
		}
		opened++
		sc := bufio.NewScanner(fh)
		for sc.Scan() {
			fs := strings.Fields(sc.Text())
			if len(fs) < 10 || fs[3] != "0A" {
				continue
			}
			i := strings.LastIndexByte(fs[1], ':')
			if i < 0 {
				continue
			}
			port, err := strconv.ParseUint(fs[1][i+1:], 16, 16)
			if err != nil {
				continue
			}
			uid, _ := strconv.ParseUint(fs[7], 10, 32)
			out = append(out, sock{int(port), uint32(uid), fs[9]})
		}
		serr := sc.Err()
		fh.Close()
		if serr != nil {
			return nil, fmt.Errorf("scan %s: %w", f, serr)
		}
	}
	if opened == 0 {
		return nil, fmt.Errorf("read net/tcp: %w", os.ErrNotExist)
	}
	return out, nil
}

// Listening returns sorted unique listening TCP ports.
func (p *Proc) Listening() ([]int, error) {
	socks, err := p.sockets()
	if err != nil {
		return nil, err
	}
	set := map[int]bool{}
	for _, s := range socks {
		set[s.port] = true
	}
	out := make([]int, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Ints(out)
	return out, nil
}

// Process returns the real uid/gid and the unit of pid.
func (p *Proc) Process(pid uint32) (ProcessInfo, error) {
	dir := path.Join(p.root(), strconv.FormatUint(uint64(pid), 10))
	b, err := os.ReadFile(path.Join(dir, "status"))
	if err != nil {
		if os.IsNotExist(err) {
			return ProcessInfo{}, fmt.Errorf("process %d: %w", pid, ErrNoProcess)
		}
		return ProcessInfo{}, err
	}
	pi := ProcessInfo{PID: pid}
	seen := 0
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok || (k != "Uid" && k != "Gid") {
			continue
		}
		f := strings.Fields(v)
		if len(f) == 0 {
			continue
		}
		n, err := strconv.ParseUint(f[0], 10, 32)
		if err != nil {
			return pi, fmt.Errorf("process %d: bad %s line", pid, k)
		}
		if k == "Uid" {
			pi.UID = uint32(n)
		} else {
			pi.GID = uint32(n)
		}
		seen++
	}
	if seen != 2 {
		return pi, fmt.Errorf("process %d: status lacks Uid/Gid", pid)
	}
	if cg, err := os.ReadFile(path.Join(dir, "cgroup")); err == nil {
		pi.Cgroup = cgroupPath(string(cg))
		pi.Unit = UnitOfCgroup(string(cg))
	}
	st, err := os.ReadFile(path.Join(dir, "stat"))
	if err != nil {
		return pi, fmt.Errorf("process %d: %w", pid, ErrNoProcess)
	}
	if pi.Comm, pi.PPID, pi.Start, err = parseStat(string(st)); err != nil {
		return pi, fmt.Errorf("process %d: %w", pid, err)
	}
	if up, err := p.uptime(); err == nil {
		pi.Age = max(0, up-time.Duration(pi.Start)*time.Second/ClockTicks)
	}
	return pi, nil
}

// parseStat reads the command name, parent and start time of a stat
// line; the name is in parentheses and may itself hold spaces and
// parentheses, so the fields after it start at the last ')'.
func parseStat(s string) (comm string, ppid uint32, start uint64, err error) {
	open, end := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if open < 0 || end < open {
		return "", 0, 0, errors.New("bad stat line")
	}
	f := strings.Fields(s[end+1:]) // f[0] is field 3 (state)
	if len(f) < 20 {
		return "", 0, 0, errors.New("short stat line")
	}
	pp, err1 := strconv.ParseUint(f[1], 10, 32)
	st, err2 := strconv.ParseUint(f[19], 10, 64)
	if err1 != nil || err2 != nil {
		return "", 0, 0, errors.New("bad stat fields")
	}
	return s[open+1 : end], uint32(pp), st, nil
}

// uptime is the time since boot (/proc/uptime).
func (p *Proc) uptime() (time.Duration, error) {
	b, err := os.ReadFile(path.Join(p.root(), "uptime"))
	if err != nil {
		return 0, err
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0, errors.New("bad uptime")
	}
	sec, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return 0, err
	}
	return time.Duration(sec * float64(time.Second)), nil
}

// cgroupPath is the unified cgroup path of a /proc/<pid>/cgroup file.
func cgroupPath(content string) string {
	for _, l := range strings.Split(content, "\n") {
		if p, ok := strings.CutPrefix(l, "0::"); ok {
			return p
		}
	}
	return ""
}

// Cmdline is the argument vector of pid (empty for a kernel thread).
func (p *Proc) Cmdline(pid uint32) ([]string, error) {
	b, err := p.read(pid, "cmdline")
	if err != nil {
		return nil, err
	}
	return nulSplit(b), nil
}

// Environ is the environment pid started with, by name. Only the host agent
// reads it (root), and only to carry the variables an admin chose.
func (p *Proc) Environ(pid uint32) (map[string]string, error) {
	b, err := p.read(pid, "environ")
	if err != nil {
		return nil, err
	}
	env := map[string]string{}
	for _, kv := range nulSplit(b) {
		if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
			env[k] = v
		}
	}
	return env, nil
}

func (p *Proc) read(pid uint32, name string) ([]byte, error) {
	b, err := os.ReadFile(path.Join(p.root(), strconv.FormatUint(uint64(pid), 10), name))
	if os.IsNotExist(err) {
		return nil, fmt.Errorf("process %d: %w", pid, ErrNoProcess)
	}
	return b, err
}

func nulSplit(b []byte) []string {
	s := strings.TrimRight(string(b), "\x00")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\x00")
}

// Processes lists every live process with its executable path. Processes
// that exit while being read are skipped.
func (p *Proc) Processes() ([]ProcessInfo, error) {
	ents, err := os.ReadDir(p.root())
	if err != nil {
		return nil, err
	}
	var out []ProcessInfo
	for _, e := range ents {
		pid, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil {
			continue
		}
		pi, err := p.Process(uint32(pid))
		if err != nil {
			continue
		}
		pi.Exe, _ = os.Readlink(path.Join(p.root(), e.Name(), "exe"))
		out = append(out, pi)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out, nil
}

// UnitOfCgroup returns the innermost .service or .scope unit named in a
// /proc/<pid>/cgroup file (unified cgroup line "0::/system.slice/x.service").
func UnitOfCgroup(content string) string {
	for _, l := range strings.Split(content, "\n") {
		if !strings.HasPrefix(l, "0::") {
			continue
		}
		parts := strings.Split(strings.TrimPrefix(l, "0::"), "/")
		for i := len(parts) - 1; i >= 0; i-- {
			if strings.HasSuffix(parts[i], ".service") || strings.HasSuffix(parts[i], ".scope") {
				return parts[i]
			}
		}
	}
	return ""
}

// Listeners returns every listening TCP socket with each process holding
// it (found through /proc/<pid>/fd links "socket:[inode]").
func (p *Proc) Listeners() ([]Listener, error) {
	socks, err := p.sockets()
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, s := range socks {
		want["socket:["+s.inode+"]"] = true
	}
	holders := map[string][]uint32{}
	if len(want) > 0 {
		ents, err := os.ReadDir(p.root())
		if err != nil {
			return nil, err
		}
		for _, e := range ents {
			pid, err := strconv.ParseUint(e.Name(), 10, 32)
			if err != nil {
				continue
			}
			fdDir := path.Join(p.root(), e.Name(), "fd")
			fds, err := os.ReadDir(fdDir)
			if err != nil {
				continue // gone or not ours to read
			}
			for _, fd := range fds {
				t, err := os.Readlink(path.Join(fdDir, fd.Name()))
				if err != nil || !want[t] {
					continue
				}
				if hs := holders[t]; len(hs) == 0 || hs[len(hs)-1] != uint32(pid) {
					holders[t] = append(hs, uint32(pid))
				}
			}
		}
	}
	type procLoc struct {
		unit   string
		cgroup string
		comm   string
	}
	locs := map[uint32]procLoc{}
	var out []Listener
	for _, s := range socks {
		hs := holders["socket:["+s.inode+"]"]
		if len(hs) == 0 {
			out = append(out, Listener{Port: s.port, UID: s.uid})
			continue
		}
		for _, pid := range hs {
			loc, ok := locs[pid]
			if !ok {
				if pi, err := p.Process(pid); err == nil {
					loc = procLoc{unit: pi.Unit, cgroup: pi.Cgroup, comm: pi.Comm}
				}
				locs[pid] = loc
			}
			out = append(out, Listener{Port: s.port, UID: s.uid, PID: pid, Unit: loc.unit, Cgroup: loc.cgroup, Comm: loc.comm})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].PID < out[j].PID
	})
	return out, nil
}

// Link is one symlink of a process directory: exe, cwd or fd/<n>.
type Link struct {
	Name   string // "exe", "cwd", "fd 7"
	Target string
}

// Links reads the exe, cwd and fd links of pid (readlink only; nothing is
// opened). Unreadable links are skipped.
func (p *Proc) Links(pid uint32) ([]Link, error) {
	dir := path.Join(p.root(), strconv.FormatUint(uint64(pid), 10))
	if _, err := os.Lstat(dir); err != nil {
		return nil, fmt.Errorf("process %d: %w", pid, ErrNoProcess)
	}
	var out []Link
	for _, n := range []string{"exe", "cwd"} {
		if t, err := os.Readlink(path.Join(dir, n)); err == nil {
			out = append(out, Link{n, t})
		}
	}
	fds, _ := os.ReadDir(path.Join(dir, "fd"))
	for _, fd := range fds {
		if t, err := os.Readlink(path.Join(dir, "fd", fd.Name())); err == nil {
			out = append(out, Link{"fd " + fd.Name(), t})
		}
	}
	return out, nil
}
