package hostfake

import (
	"context"
	"errors"
	"math"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// DropIn is the file name of airctl's drop-in inside <unit>.d/ (the
// name host/systemd writes).
const DropIn = "50-airctl.conf"

// Units is an in-memory systemd.
type Units struct {
	mu     sync.Mutex
	Files  *UnitFiles
	State  map[string]*spi.UnitStatus
	FailOn map[string]bool // unit → start fails
	// FailOnce makes the next job "<verb> <unit>" fail (state unchanged)
	FailOnce map[string]bool
	Calls    []string
	Reloads  int
	// Identity resolves the configured User/Group of a started unit to the
	// uid/gid of its fake main process (nil = 0:0).
	Identity func(user, group string) (uint32, uint32)
	// Procs are the fake main processes of active units.
	Procs map[uint32]spi.ProcessInfo
	// OnStart runs after a successful start of the unit (an engine the
	// unit stands for comes up).
	OnStart  map[string]func()
	nextPID  uint32
	watchers []watcher
}

// watcher is one Watch subscription.
type watcher struct {
	units map[string]bool
	ch    chan spi.UnitEvent
}

// NewUnits creates a systemd backed by the unit files.
func NewUnits(uf *UnitFiles) *Units {
	return &Units{Files: uf, State: map[string]*spi.UnitStatus{}, FailOn: map[string]bool{}, FailOnce: map[string]bool{}, Procs: map[uint32]spi.ProcessInfo{}}
}

func (u *Units) st(unit string) *spi.UnitStatus {
	s, ok := u.State[unit]
	if !ok {
		s = &spi.UnitStatus{Name: unit, ActiveState: "inactive", SubState: "dead", UnitFileState: "disabled"}
		u.State[unit] = s
	}
	return s
}

func (u *Units) has(unit string) bool {
	_, err := u.Files.Fragment(unit)
	return err == nil
}

// text is the unit as systemd sees it: fragment, then airctl's drop-in.
func (u *Units) text(unit string) string {
	frag, _ := u.Files.Fragment(unit)
	drop, _, err := u.Files.Read(unit)
	if err != nil {
		return string(frag)
	}
	return string(frag) + "\n" + string(drop)
}

// DaemonReload counts a daemon-reload.
func (u *Units) DaemonReload(ctx context.Context) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.Reloads++
	u.Calls = append(u.Calls, "reload")
	return nil
}

func (u *Units) job(verb, unit string, fn func(s *spi.UnitStatus)) (spi.JobResult, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.Calls = append(u.Calls, verb+" "+unit)
	if !u.has(unit) {
		return "", fault.New(fault.NotFound, "%s", "unit "+unit+" not found")
	}
	if u.FailOnce[verb+" "+unit] {
		delete(u.FailOnce, verb+" "+unit)
		return "failed", fault.New(fault.ServiceFailed, "%s", verb+" "+unit+": job result failed")
	}
	if verb != "stop" && u.FailOn[unit] {
		s := u.st(unit)
		s.ActiveState, s.SubState = "failed", "failed"
		u.signal(unit, s)
		return "failed", fault.New(fault.ServiceFailed, "%s", verb+" "+unit+": job result failed")
	}
	s := u.st(unit)
	fn(s)
	if verb != "enable" {
		u.signal(unit, s)
	}
	return "done", nil
}

// signal tells the watchers of unit its state after a job, like systemd's
// PropertiesChanged (call with u.mu held).
func (u *Units) signal(unit string, s *spi.UnitStatus) {
	u.notify(spi.UnitEvent{Unit: unit, ActiveState: s.ActiveState, SubState: s.SubState, Kind: spi.UnitChanged})
}

func (u *Units) notify(e spi.UnitEvent) {
	for _, w := range u.watchers {
		if w.units[e.Unit] {
			select {
			case w.ch <- e:
			default: // a watcher that does not keep up loses signals, as on the bus
			}
		}
	}
}

// Emit sends a unit signal without a state change (a reload, an
// admin's systemctl outside airctl).
func (u *Units) Emit(e spi.UnitEvent) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.notify(e)
}

func running(s *spi.UnitStatus) { s.ActiveState, s.SubState = "active", "running" }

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
func (u *Units) spawn(unit string, s *spi.UnitStatus) {
	if s.MainPID != 0 {
		delete(u.Procs, s.MainPID)
	}
	user, group, _ := unitConfig(u.text(unit))
	var uid, gid uint32
	if u.Identity != nil {
		uid, gid = u.Identity(user, group)
	}
	u.nextPID++
	s.MainPID = 5000 + u.nextPID
	u.Procs[s.MainPID] = spi.ProcessInfo{PID: s.MainPID, UID: uid, GID: gid, Unit: unit}
}

// Start starts.
func (u *Units) Start(ctx context.Context, unit string) (spi.JobResult, error) {
	r, err := u.job("start", unit, func(s *spi.UnitStatus) {
		if s.ActiveState != "active" {
			u.spawn(unit, s)
		}
		running(s)
	})
	if f := u.OnStart[unit]; err == nil && f != nil {
		f()
	}
	return r, err
}

// Stop stops.
func (u *Units) Stop(ctx context.Context, unit string) (spi.JobResult, error) {
	return u.job("stop", unit, func(s *spi.UnitStatus) {
		delete(u.Procs, s.MainPID)
		s.ActiveState, s.SubState, s.MainPID = "inactive", "dead", 0
	})
}

// Restart restarts.
func (u *Units) Restart(ctx context.Context, unit string) (spi.JobResult, error) {
	return u.job("restart", unit, func(s *spi.UnitStatus) { u.spawn(unit, s); running(s) })
}

// ReloadOrRestart reloads or restarts.
func (u *Units) ReloadOrRestart(ctx context.Context, unit string) (spi.JobResult, error) {
	return u.job("reload-or-restart", unit, func(s *spi.UnitStatus) {
		if s.ActiveState != "active" {
			u.spawn(unit, s)
		}
		running(s)
	})
}

// Reload runs the unit's reload command (a unit without ExecReload=
// fails, as systemd refuses the job).
func (u *Units) Reload(ctx context.Context, unit string) (spi.JobResult, error) {
	if !strings.Contains(u.text(unit), "\nExecReload=") && u.has(unit) {
		u.mu.Lock()
		u.Calls = append(u.Calls, "reload "+unit)
		u.mu.Unlock()
		return "", fault.New(fault.ServiceFailed, "%s", "reload "+unit+": unit cannot be reloaded")
	}
	return u.job("reload", unit, func(*spi.UnitStatus) {})
}

// Enable enables.
func (u *Units) Enable(ctx context.Context, unit string) error {
	_, err := u.job("enable", unit, func(s *spi.UnitStatus) { s.UnitFileState = "enabled" })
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
func (u *Units) Status(ctx context.Context, unit string) (spi.UnitStatus, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.has(unit) {
		if s, ok := u.State[unit]; ok && s.ActiveState == "active" {
			return *s, nil
		}
		return spi.UnitStatus{Name: unit, LoadState: "not-found"}, fault.New(fault.NotFound, "%s", "unit "+unit+" not found")
	}
	s := *u.st(unit)
	s.LoadState = "loaded"
	s.User, s.Group, s.ExecStart = unitConfig(u.text(unit))
	s.FragmentPath, _, _ = u.Files.fragment(unit)
	s.CanReload = strings.Contains(u.text(unit), "\nExecReload=")
	s.CPUUsageNSec, s.MemoryCurrent, s.MemoryMax, s.TasksCurrent, s.IOReadBytes, s.IOWriteBytes = math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64
	if s.ActiveState == "active" {
		s.CPUUsageNSec, s.MemoryCurrent, s.TasksCurrent, s.IOReadBytes, s.IOWriteBytes = 1_000_000_000, 8<<20, 1, 4096, 0
	}
	s.DropInPaths = nil
	if _, _, err := u.Files.Read(unit); err == nil {
		s.DropInPaths = []string{u.Files.DropInPath(unit)}
	}
	return s, nil
}

// List lists units.
func (u *Units) List(ctx context.Context, pattern string) ([]spi.UnitListEntry, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	var out []spi.UnitListEntry
	for _, n := range u.Files.names() {
		if ok, _ := path.Match(pattern, n); ok {
			s := u.st(n)
			out = append(out, spi.UnitListEntry{Name: n, ActiveState: s.ActiveState, SubState: s.SubState, FileState: s.UnitFileState})
		}
	}
	return out, nil
}

// Watch follows the units' signals (jobs and Emit) until ctx ends.
func (u *Units) Watch(ctx context.Context, units []string) (<-chan spi.UnitEvent, error) {
	w := watcher{units: map[string]bool{}, ch: make(chan spi.UnitEvent, 64)}
	for _, n := range units {
		w.units[n] = true
	}
	u.mu.Lock()
	u.watchers = append(u.watchers, w)
	u.mu.Unlock()
	go func() {
		<-ctx.Done()
		u.mu.Lock()
		defer u.mu.Unlock()
		for i := range u.watchers {
			if u.watchers[i].ch == w.ch {
				u.watchers = append(u.watchers[:i], u.watchers[i+1:]...)
				break
			}
		}
		close(w.ch)
	}()
	return w.ch, nil
}

// RunTransient records the call and fails when argv mentions "fail".
func (u *Units) RunTransient(ctx context.Context, name string, argv []string, env []string) (spi.JobResult, int32, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.Calls = append(u.Calls, "transient "+name+" "+strings.Join(argv, " "))
	if strings.Contains(strings.Join(argv, " "), "fail") {
		return "failed", 100, fault.New(fault.ServiceFailed, "%s", "failed")
	}
	return "done", 0, nil
}

// StartTransient records the call ("respawn NAME ARGV…") and fails when
// argv mentions "fail".
func (u *Units) StartTransient(ctx context.Context, name string, s spi.Transient) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.Calls = append(u.Calls, "respawn "+name+" "+strings.Join(s.Argv, " "))
	if strings.Contains(strings.Join(s.Argv, " "), "fail") {
		return fault.New(fault.ServiceFailed, "%s", "failed")
	}
	return nil
}

// UnitFiles is an in-memory admin unit directory backed by Files: unit
// files (vendor stand-ins written by tests, or airctl's base units) and
// airctl's drop-ins in <unit>.d/, laid out exactly as adapter/unitfile
// does.
type UnitFiles struct {
	FS      *Files
	UnitDir string
	// VendorDir holds vendor unit files (/usr/lib/systemd/system): a unit
	// file in UnitDir overrides one there, as in systemd.
	VendorDir string
	Invalid   map[string]bool // units whose verification fails
	Journal   map[string][]string
}

// NewUnitFiles creates unit files under dir in fs.
func NewUnitFiles(fs *Files, dir string) *UnitFiles {
	return &UnitFiles{FS: fs, UnitDir: dir, VendorDir: "/usr/lib/systemd/system", Invalid: map[string]bool{}, Journal: map[string][]string{}}
}

// names lists the units that have a fragment (systemd ignores a unit with
// drop-ins only).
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

// DropInPath is airctl's drop-in of unit.
func (uf *UnitFiles) DropInPath(unit string) string {
	return path.Join(uf.UnitDir, unit+".d", DropIn)
}

// Fragment reads the unit file systemd loads: the one in UnitDir (an
// admin unit, a vendor stand-in written there by a test, or airctl's
// base), else the vendor one.
func (uf *UnitFiles) Fragment(unit string) ([]byte, error) {
	_, b, err := uf.fragment(unit)
	return b, err
}

// fragment is Fragment with its path.
func (uf *UnitFiles) fragment(unit string) (string, []byte, error) {
	for _, dir := range []string{uf.UnitDir, uf.VendorDir} {
		if dir == "" {
			continue
		}
		p := path.Join(dir, unit)
		b, _, err := uf.FS.ReadFile(p, 1<<20)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		return p, b, err
	}
	return "", nil, nf(unit)
}

// own reads the unit file in UnitDir only.
func (uf *UnitFiles) own(unit string) ([]byte, error) {
	b, _, err := uf.FS.ReadFile(path.Join(uf.UnitDir, unit), 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nf(unit)
	}
	return b, err
}

// Read reads airctl's drop-in.
func (uf *UnitFiles) Read(unit string) ([]byte, uint32, error) {
	b, fi, err := uf.FS.ReadFile(uf.DropInPath(unit), 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nf(unit)
	}
	return b, fi.Mode, err
}

// Write writes the drop-in and, with base, the base unit when no unit file
// is there.
func (uf *UnitFiles) Write(unit string, dropIn []byte, base bool) error {
	if base {
		if _, err := uf.own(unit); err != nil {
			if err := uf.FS.WriteFile(path.Join(uf.UnitDir, unit), machine.BaseUnit(unit, DropIn), 0o644, 0, 0); err != nil {
				return err
			}
		}
	}
	if err := uf.FS.EnsureDir(path.Join(uf.UnitDir, unit+".d"), 0o755, 0, 0); err != nil {
		return err
	}
	return uf.FS.WriteFile(uf.DropInPath(unit), dropIn, 0o644, 0, 0)
}

// Remove removes the drop-in and airctl's base unit.
func (uf *UnitFiles) Remove(unit string) error {
	_ = uf.FS.Remove(uf.DropInPath(unit))
	_ = uf.FS.Remove(path.Join(uf.UnitDir, unit+".d"))
	if b, err := uf.own(unit); err == nil && machine.IsBaseUnit(b) {
		return uf.FS.Remove(path.Join(uf.UnitDir, unit))
	}
	return nil
}

// Verify fails for units in Invalid.
func (uf *UnitFiles) Verify(ctx context.Context, unit, fragment string, dropIn []byte) error {
	if uf.Invalid[unit] {
		return errors.New("verification failed")
	}
	return nil
}

// Logs reads the canned journal: entry i is stamped at unix second i+1
// and its cursor is "c<i>".
func (uf *UnitFiles) Logs(ctx context.Context, unit string, q spi.LogQuery) (spi.LogChunk, error) {
	all := uf.Journal[unit]
	from := 0
	switch {
	case q.Cursor != "":
		n, err := strconv.Atoi(strings.TrimPrefix(q.Cursor, "c"))
		if err != nil || !strings.HasPrefix(q.Cursor, "c") {
			return spi.LogChunk{}, fault.User(fault.Invalid, "err.detail.systemd.malformed_journal_cursor", nil, "malformed journal cursor")
		}
		from = n + 1
	case q.Since > 0:
		from = int(q.Since) - 1
	default:
		from = len(all) - max(q.Tail, 1)
	}
	from = min(max(from, 0), len(all))
	out := spi.LogChunk{Cursor: q.Cursor}
	size := 0
	for i := from; i < len(all); i++ {
		size += len(all[i])
		if len(out.Lines) == q.MaxLines || size > q.MaxBytes {
			out.Cut = true
			break
		}
		out.Lines = append(out.Lines, spi.LogLine{At: int64(i + 1), Text: all[i]})
		out.Cursor = "c" + strconv.Itoa(i)
	}
	return out, nil
}

// CallLog returns the calls received so far.
func (u *Units) CallLog() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.Calls...)
}
