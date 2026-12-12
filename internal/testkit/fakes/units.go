package fakes

import (
	"context"
	"errors"
	"os"
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Units is an in-memory systemd.
type Units struct {
	mu      sync.Mutex
	Files   *UnitFiles
	State   map[string]*port.UnitStatus
	FailOn  map[string]bool // unit → start fails
	Calls   []string
	Reloads int
	// Identity resolves the configured User/Group of a started unit to the
	// uid/gid of its fake main process (nil = 0:0).
	Identity func(user, group string) (uint32, uint32)
	// Procs are the fake main processes of active units.
	Procs   map[uint32]port.ProcessInfo
	nextPID uint32
}

// NewUnits creates a systemd backed by the unit files.
func NewUnits(uf *UnitFiles) *Units {
	return &Units{Files: uf, State: map[string]*port.UnitStatus{}, FailOn: map[string]bool{}, Procs: map[uint32]port.ProcessInfo{}}
}

func (u *Units) st(unit string) *port.UnitStatus {
	s, ok := u.State[unit]
	if !ok {
		s = &port.UnitStatus{Name: unit, ActiveState: "inactive", SubState: "dead", UnitFileState: "disabled"}
		u.State[unit] = s
	}
	return s
}

func (u *Units) has(unit string) bool {
	_, _, err := u.Files.Read(unit)
	return err == nil
}

// DaemonReload counts a daemon-reload.
func (u *Units) DaemonReload(ctx context.Context) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.Reloads++
	u.Calls = append(u.Calls, "reload")
	return nil
}

func (u *Units) job(verb, unit string, fn func(s *port.UnitStatus)) (port.JobResult, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.Calls = append(u.Calls, verb+" "+unit)
	if !u.has(unit) {
		return "", fault.New(fault.NotFound, "%s", "unit "+unit+" not found")
	}
	if verb != "stop" && u.FailOn[unit] {
		s := u.st(unit)
		s.ActiveState, s.SubState = "failed", "failed"
		return "failed", fault.New(fault.Unit, "%s", verb+" "+unit+": job result failed")
	}
	fn(u.st(unit))
	return "done", nil
}

func running(s *port.UnitStatus) { s.ActiveState, s.SubState = "active", "running" }

// unitConfig reads User=, Group= and the ExecStart argv from a unit text.
func unitConfig(text string) (user, group string, argv []string) {
	for _, l := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		switch k {
		case "User":
			user = v
		case "Group":
			group = v
		case "ExecStart":
			argv = splitQuoted(v)
		}
	}
	return
}

func splitQuoted(v string) []string {
	var out []string
	var cur strings.Builder
	in, esc, any := false, false, false
	for _, r := range v {
		switch {
		case esc:
			cur.WriteRune(r)
			esc = false
		case r == '\\' && in:
			esc = true
		case r == '"':
			in = !in
			any = true
		case r == ' ' && !in:
			if any || cur.Len() > 0 {
				out = append(out, strings.ReplaceAll(strings.ReplaceAll(cur.String(), "%%", "%"), "$$", "$"))
			}
			cur.Reset()
			any = false
		default:
			cur.WriteRune(r)
		}
	}
	if any || cur.Len() > 0 {
		out = append(out, strings.ReplaceAll(strings.ReplaceAll(cur.String(), "%%", "%"), "$$", "$"))
	}
	return out
}

// spawn gives an active unit a fake main process (call with u.mu held).
func (u *Units) spawn(unit string, s *port.UnitStatus) {
	if s.MainPID != 0 {
		delete(u.Procs, s.MainPID)
	}
	text, _, _ := u.Files.Read(unit)
	user, group, _ := unitConfig(string(text))
	var uid, gid uint32
	if u.Identity != nil {
		uid, gid = u.Identity(user, group)
	}
	u.nextPID++
	s.MainPID = 5000 + u.nextPID
	u.Procs[s.MainPID] = port.ProcessInfo{PID: s.MainPID, UID: uid, GID: gid, Unit: unit}
}

// Start starts.
func (u *Units) Start(ctx context.Context, unit string) (port.JobResult, error) {
	return u.job("start", unit, func(s *port.UnitStatus) {
		if s.ActiveState != "active" {
			u.spawn(unit, s)
		}
		running(s)
	})
}

// Stop stops.
func (u *Units) Stop(ctx context.Context, unit string) (port.JobResult, error) {
	return u.job("stop", unit, func(s *port.UnitStatus) {
		delete(u.Procs, s.MainPID)
		s.ActiveState, s.SubState, s.MainPID = "inactive", "dead", 0
	})
}

// Restart restarts.
func (u *Units) Restart(ctx context.Context, unit string) (port.JobResult, error) {
	return u.job("restart", unit, func(s *port.UnitStatus) { u.spawn(unit, s); running(s) })
}

// ReloadUnit reloads a running unit; an inactive one is an error, as on
// systemd.
func (u *Units) ReloadUnit(ctx context.Context, unit string) (port.JobResult, error) {
	u.mu.Lock()
	inactive := u.has(unit) && u.st(unit).ActiveState != "active"
	u.mu.Unlock()
	if inactive {
		return "", fault.New(fault.Unit, "%s", "unit "+unit+" is not active")
	}
	return u.job("reload", unit, func(*port.UnitStatus) {})
}

// ReloadOrRestart reloads or restarts.
func (u *Units) ReloadOrRestart(ctx context.Context, unit string) (port.JobResult, error) {
	return u.job("reload-or-restart", unit, func(s *port.UnitStatus) {
		if s.ActiveState != "active" {
			u.spawn(unit, s)
		}
		running(s)
	})
}

// Enable enables.
func (u *Units) Enable(ctx context.Context, unit string) error {
	_, err := u.job("enable", unit, func(s *port.UnitStatus) { s.UnitFileState = "enabled" })
	return err
}

// Disable disables.
func (u *Units) Disable(ctx context.Context, unit string) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.Calls = append(u.Calls, "disable "+unit)
	u.st(unit).UnitFileState = "disabled"
	return nil
}

// Status reports status.
func (u *Units) Status(ctx context.Context, unit string) (port.UnitStatus, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.has(unit) {
		if s, ok := u.State[unit]; ok && s.ActiveState == "active" {
			return *s, nil
		}
		return port.UnitStatus{Name: unit, LoadState: "not-found"}, fault.New(fault.NotFound, "%s", "unit "+unit+" not found")
	}
	s := *u.st(unit)
	s.LoadState = "loaded"
	text, _, _ := u.Files.Read(unit)
	s.User, s.Group, s.ExecStart = unitConfig(string(text))
	s.FragmentPath = path.Join(u.Files.UnitDir, unit)
	if s.FragmentPath == "" {
		s.FragmentPath = "/etc/systemd/system/" + unit
	}
	return s, nil
}

// List lists units.
func (u *Units) List(ctx context.Context, pattern string) ([]port.UnitListEntry, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	var out []port.UnitListEntry
	for _, n := range u.Files.names() {
		if ok, _ := path.Match(pattern, n); ok {
			s := u.st(n)
			out = append(out, port.UnitListEntry{Name: n, ActiveState: s.ActiveState, SubState: s.SubState, FileState: s.UnitFileState})
		}
	}
	return out, nil
}

// Watch returns a channel closed with ctx.
func (u *Units) Watch(ctx context.Context, units []string) (<-chan port.UnitEvent, error) {
	ch := make(chan port.UnitEvent)
	go func() { <-ctx.Done(); close(ch) }()
	return ch, nil
}

// RunTransient records the call and fails when argv mentions "fail".
func (u *Units) RunTransient(ctx context.Context, name string, argv []string, env []string) (port.JobResult, int32, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.Calls = append(u.Calls, "transient "+name+" "+strings.Join(argv, " "))
	if strings.Contains(strings.Join(argv, " "), "fail") {
		return "failed", 100, fault.New(fault.Unit, "%s", "failed")
	}
	return "done", 0, nil
}

// UnitFiles is an in-memory unit directory backed by Files.
type UnitFiles struct {
	FS      *Files
	UnitDir string
	Invalid map[string]bool // units whose verification fails
	Journal map[string][]string
}

// NewUnitFiles creates unit files under dir in fs.
func NewUnitFiles(fs *Files, dir string) *UnitFiles {
	return &UnitFiles{FS: fs, UnitDir: dir, Invalid: map[string]bool{}, Journal: map[string][]string{}}
}

func (uf *UnitFiles) names() []string {
	uf.FS.mu.Lock()
	defer uf.FS.mu.Unlock()
	var out []string
	for p, e := range uf.FS.M {
		if path.Dir(p) == uf.UnitDir && !e.info.IsDir {
			out = append(out, path.Base(p))
		}
	}
	sort.Strings(out)
	return out
}

// Dir returns the unit dir.
func (uf *UnitFiles) Dir() string { return uf.UnitDir }

// Read reads a unit.
func (uf *UnitFiles) Read(unit string) ([]byte, uint32, error) {
	b, fi, err := uf.FS.ReadFile(path.Join(uf.UnitDir, unit), 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nf(unit)
	}
	return b, fi.Mode, err
}

// Write writes a unit.
func (uf *UnitFiles) Write(unit string, data []byte, mode uint32) error {
	return uf.FS.WriteFile(path.Join(uf.UnitDir, unit), data, mode, 0, 0)
}

// Remove removes a unit.
func (uf *UnitFiles) Remove(unit string) error { return uf.FS.Remove(path.Join(uf.UnitDir, unit)) }

// Verify fails for units in Invalid.
func (uf *UnitFiles) Verify(ctx context.Context, unit string, data []byte) error {
	if uf.Invalid[unit] {
		return errors.New("verification failed")
	}
	return nil
}

// Logs returns canned journal lines.
func (uf *UnitFiles) Logs(ctx context.Context, unit string, lines int) ([]string, error) {
	return uf.Journal[unit], nil
}
