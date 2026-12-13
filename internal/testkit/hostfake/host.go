package hostfake

import (
	"context"
	"errors"
	"sort"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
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
	Units  *Units
	Listen []spi.Listener
	// Extra are processes outside fake units; Links their (and units')
	// exe/cwd/fd paths.
	Extra []spi.ProcessInfo
	Links map[uint32][]monitor.ObservedPath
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
func (p *Procs) Paths(pid uint32) ([]monitor.ObservedPath, error) { return p.Links[pid], nil }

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

// Listeners returns Listen.
func (p *Procs) Listeners() ([]spi.Listener, error) { return p.Listen, nil }

// Containers reports fixed running containers.
type Containers struct{ Up map[string]bool }

// Running returns Up.
func (c *Containers) Running(ctx context.Context) (map[string]bool, error) { return c.Up, nil }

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
func (a *ExecSink) Write(e audit.Entry) error {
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
	_ spi.Accounts   = (*Accounts)(nil)
	_ spi.Files      = (*Files)(nil)
	_ spi.Units      = (*Units)(nil)
	_ spi.UnitFiles  = (*UnitFiles)(nil)
	_ spi.Dropped    = (*Dropped)(nil)
	_ spi.KeyGen     = (*KeyGen)(nil)
	_ spi.Ports      = (*Ports)(nil)
	_ spi.Containers = (*Containers)(nil)
	_ spi.Processes  = (*Procs)(nil)
	_ spi.Packages   = (*Packages)(nil)
	_ port.ExecSink  = (*ExecSink)(nil)
	_ spi.Sshd       = (*Sshd)(nil)
)
