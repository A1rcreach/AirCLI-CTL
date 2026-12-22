package hostfake

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// KeyGen generates a fixed key.
type KeyGen struct{ FS *Files }

// Generate writes fake key files and returns a fixed public key.
func (k *KeyGen) Generate(ctx context.Context, priv, comment string) (string, error) {
	pub := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl " + comment
	_ = k.FS.WriteFile(priv, []byte("PRIVATE"), 0o600, 0, 0)
	_ = k.FS.WriteFile(priv+".pub", []byte(pub+"\n"), 0o644, 0, 0)
	return pub, nil
}

// Ports reports fixed listening ports.
type Ports struct{ Open []int }

// Listening returns Open.
func (p *Ports) Listening() ([]int, error) { return p.Open, nil }

// Procs is a fake /proc: the main processes of fake units plus Listen.
type Procs struct {
	Units     *Units
	Listen    []spi.Listener
	ListenErr error
	// Extra are processes outside fake units; Links their (and units')
	// exe/cwd/fd paths.
	Extra []spi.ProcessInfo
	Links map[uint32][]spi.ProcessPath
	// Snaps are how Extra processes were started, Env their environments;
	// Stopped lists the PIDs Stop stopped, FailStop makes it fail.
	Snaps    map[uint32]spi.ProcessSnapshot
	Env      map[uint32]map[string]string
	Stopped  []uint32
	FailStop error
}

// All returns unit main processes and Extra.
func (p *Procs) All() ([]spi.ProcessInfo, error) {
	p.Units.mu.Lock()
	out := make([]spi.ProcessInfo, 0, len(p.Units.Procs)+len(p.Extra))
	for _, pi := range p.Units.Procs {
		out = append(out, pi)
	}
	p.Units.mu.Unlock()
	out = append(out, p.Extra...)
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out, nil
}

// Paths returns Links[pid].
func (p *Procs) Paths(pid uint32) ([]spi.ProcessPath, error) { return p.Links[pid], nil }

// Process returns the fake main process pid.
func (p *Procs) Process(pid uint32) (spi.ProcessInfo, error) {
	p.Units.mu.Lock()
	defer p.Units.mu.Unlock()
	pi, ok := p.Units.Procs[pid]
	if !ok {
		for _, x := range p.Extra {
			if x.PID == pid {
				return x, nil
			}
		}
		return pi, nf("process")
	}
	return pi, nil
}

// Listeners returns Listen, or ListenErr if set.
func (p *Procs) Listeners() ([]spi.Listener, error) {
	if p.ListenErr != nil {
		return nil, p.ListenErr
	}
	return p.Listen, nil
}

// Snapshot returns Snaps[pid] (its ProcessInfo is the Extra entry).
func (p *Procs) Snapshot(pid uint32) (spi.ProcessSnapshot, error) {
	pi, err := p.Process(pid)
	if err != nil {
		return spi.ProcessSnapshot{}, err
	}
	s := p.Snaps[pid]
	s.ProcessInfo = pi
	s.EnvNames = slices.Sorted(maps.Keys(p.Env[pid]))
	return s, nil
}

// Environ returns Env[pid] while pid has the start time start.
func (p *Procs) Environ(pid uint32, start uint64) (map[string]string, error) {
	pi, err := p.Process(pid)
	if err != nil {
		return nil, err
	}
	if pi.Start != start {
		return nil, fault.User(fault.Conflict, "err.detail.host.process_is_another_process_now", map[string]string{"process": fmt.Sprint(pid)}, "process %d is another process now", pid)
	}
	return p.Env[pid], nil
}

// Stop removes the processes of ps from Extra (FailStop: it fails
// instead) and records them in Stopped.
func (p *Procs) Stop(ctx context.Context, ps []spi.ProcessID, grace time.Duration) error {
	if p.FailStop != nil {
		return p.FailStop
	}
	for i, x := range ps {
		j := slices.IndexFunc(p.Extra, func(e spi.ProcessInfo) bool { return e.PID == x.PID && e.Start == x.Start })
		if j < 0 {
			if i == 0 {
				return fault.User(fault.Conflict, "err.detail.host.process_is_another_process_now", map[string]string{"process": fmt.Sprint(x.PID)}, "process %d is another process now", x.PID)
			}
			continue
		}
		p.Extra = slices.Delete(p.Extra, j, j+1)
		p.Stopped = append(p.Stopped, x.PID)
	}
	return nil
}

// Packages reports installed packages.
type Packages struct{ Installed_ map[string]bool }

// Installed reports installation.
func (p *Packages) Installed(ctx context.Context, pkg string) (bool, error) {
	return p.Installed_[pkg], nil
}

// ExecSink records the exec_log records sent to journald.
type ExecSink struct {
	Seq  int64
	Fail bool
}

// Write records the head.
func (a *ExecSink) Write(e spi.AnchorRecord) error {
	if a.Fail {
		return errors.New("journald unavailable")
	}
	a.Seq = e.Seq
	return nil
}

// Sshd fakes sshd -t/-T.
type Sshd struct {
	Path string
	Fail bool
}

// DropInPath returns the drop-in path.
func (s *Sshd) DropInPath() string { return s.Path }

// Test fails when Fail is set.
func (s *Sshd) Test(ctx context.Context) error {
	if s.Fail {
		return errors.New("sshd -t: bad configuration")
	}
	return nil
}

// Effective returns a fixed config.
func (s *Sshd) Effective(ctx context.Context) (string, error) {
	return "passwordauthentication no\npermitrootlogin prohibit-password\n", nil
}

var (
	_ spi.Accounts  = (*Accounts)(nil)
	_ spi.Files     = (*Files)(nil)
	_ spi.Units     = (*Units)(nil)
	_ spi.UnitFiles = (*UnitFiles)(nil)
	_ spi.Dropped   = (*Dropped)(nil)
	_ spi.KeyGen    = (*KeyGen)(nil)
	_ spi.Ports     = (*Ports)(nil)
	_ spi.Processes = (*Procs)(nil)
	_ spi.Signaler  = (*Procs)(nil)
	_ spi.Packages  = (*Packages)(nil)
	_ spi.Anchor    = (*ExecSink)(nil)
	_ spi.Sshd      = (*Sshd)(nil)
)
