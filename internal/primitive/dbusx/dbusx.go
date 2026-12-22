// Package dbusx is the system-bus primitive for systemd
// (org.freedesktop.systemd1): connection, Subscribe, job correlation
// through JobRemoved (subscribed before the call), PropertiesChanged
// delivery on exact unit object paths, and typed property reads. Only
// interfaces present in systemd 255 are used; see docs/spec/systemd-dbus.md.
// Nothing polls. It is the only package that imports godbus, and it knows
// nothing about ports or the API: adapter/systemd translates.
package dbusx

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
)

// JobResult is a systemd job outcome ("done", "failed", ...).
type JobResult string

// UnitStatus is a structured unit state.
type UnitStatus struct {
	Name           string
	LoadState      string
	ActiveState    string
	SubState       string
	UnitFileState  string
	FragmentPath   string
	MainPID        uint32
	NRestarts      uint32
	ExecMainStatus int32
	User           string
	Group          string
	WorkingDir     string
	ExecStart      []string
	DropInPaths    []string
	// ReloadedUsec is when the latest reload of a service started: the
	// newest start time over all its ExecReload= commands (realtime
	// microseconds, 0 = never reloaded).
	ReloadedUsec uint64
	// LoadError is why the unit failed to load ("" when it loaded).
	LoadError string
	// CanReload says the unit has a reload command.
	CanReload bool
	// Resource counters of a service (math.MaxUint64 = not kept: resource
	// accounting is off or the service has no cgroup yet).
	CPUUsageNSec, MemoryCurrent, MemoryMax, TasksCurrent, IOReadBytes, IOWriteBytes uint64
	// TriggeredBy names units that trigger this unit (e.g. .socket units for
	// socket activation); SocketPorts are the TCP ports configured on those
	// .socket units.
	TriggeredBy []string
	SocketPorts []int
}

// Event kinds.
const (
	EventChanged   = "changed" // PropertiesChanged on a watched unit
	EventJob       = "job"     // JobRemoved for a watched unit (Result set)
	EventUnitFiles = "files"   // UnitFilesChanged (manager-wide; Unit empty)
)

// Event is a unit state change.
type Event struct {
	Unit        string
	ActiveState string
	SubState    string
	Result      string
	Kind        string
}

// UnitListEntry is one unit from a listing.
type UnitListEntry struct {
	Name        string
	ActiveState string
	SubState    string
	FileState   string
}

const (
	busName   = "org.freedesktop.systemd1"
	mgrPath   = dbus.ObjectPath("/org/freedesktop/systemd1")
	mgrIface  = "org.freedesktop.systemd1.Manager"
	unitIface = "org.freedesktop.systemd1.Unit"
	svcIface  = "org.freedesktop.systemd1.Service"
	propIface = "org.freedesktop.DBus.Properties"
	unitNS    = "/org/freedesktop/systemd1/unit"
)

// ErrorKind classifies a systemd failure.
type ErrorKind int

// Error kinds.
const (
	Failed   ErrorKind = iota // any other bus or job failure
	NotFound                  // no such unit / unit not loaded
	Denied                    // access denied by the bus or polkit
)

// UnitError is a systemd failure.
type UnitError struct {
	Kind ErrorKind
	Msg  string
}

func (e *UnitError) Error() string { return e.Msg }

func mapErr(op string, err error) error {
	if err == nil {
		return nil
	}
	var de dbus.Error
	if errors.As(err, &de) {
		switch de.Name {
		case "org.freedesktop.systemd1.NoSuchUnit", "org.freedesktop.systemd1.LoadFailed":
			return &UnitError{NotFound, fmt.Sprintf("%s: %s", op, de.Error())}
		case "org.freedesktop.DBus.Error.AccessDenied", "org.freedesktop.DBus.Error.InteractiveAuthorizationRequired":
			return &UnitError{Denied, fmt.Sprintf("%s: %s", op, de.Error())}
		}
		return &UnitError{Failed, fmt.Sprintf("%s: %s", op, de.Error())}
	}
	return &UnitError{Failed, fmt.Sprintf("%s: %v", op, err)}
}

// Conn is a connection to systemd.
type Conn struct {
	conn    *dbus.Conn
	timeout time.Duration

	mu       sync.Mutex
	waiters  map[dbus.ObjectPath]chan string
	finished map[dbus.ObjectPath]string // JobRemoved seen before the caller registered: job → result
	order    []dbus.ObjectPath          // finished jobs, oldest first (bounded by maxFinished)
	watchers map[int]*watcher
	nextW    int
	sigs     chan *dbus.Signal
	closed   chan struct{}
}

// maxFinished bounds the results kept for jobs nobody waited for yet.
const maxFinished = 256

type watcher struct {
	paths map[dbus.ObjectPath]string // path → unit name
	names map[string]bool
	ch    chan Event
}

// send delivers without blocking the bus: a slow consumer loses events.
func (w *watcher) send(ev Event) {
	select {
	case w.ch <- ev:
	default:
	}
}

// Dial connects to the bus at addr ("" = system bus) and subscribes to
// systemd signals.
func Dial(addr string) (*Conn, error) {
	var conn *dbus.Conn
	var err error
	if addr == "" {
		conn, err = dbus.ConnectSystemBus()
	} else {
		conn, err = dbus.Connect(addr)
	}
	if err != nil {
		return nil, fmt.Errorf("connect D-Bus: %w", err)
	}
	m := &Conn{conn: conn, timeout: 5 * time.Minute,
		waiters: map[dbus.ObjectPath]chan string{}, finished: map[dbus.ObjectPath]string{},
		watchers: map[int]*watcher{}, sigs: make(chan *dbus.Signal, 256), closed: make(chan struct{})}
	if err := conn.AddMatchSignal(dbus.WithMatchObjectPath(mgrPath), dbus.WithMatchInterface(mgrIface), dbus.WithMatchMember("JobRemoved")); err != nil {
		conn.Close()
		return nil, err
	}
	if err := conn.AddMatchSignal(dbus.WithMatchObjectPath(mgrPath), dbus.WithMatchInterface(mgrIface), dbus.WithMatchMember("UnitFilesChanged")); err != nil {
		conn.Close()
		return nil, err
	}
	conn.Signal(m.sigs)
	go m.dispatch()
	if err := m.mgr().Call(mgrIface+".Subscribe", 0).Err; err != nil {
		var de dbus.Error
		// Already subscribed is fine.
		if !errors.As(err, &de) || de.Name != "org.freedesktop.systemd1.AlreadySubscribed" {
			conn.Close()
			return nil, mapErr("Subscribe", err)
		}
	}
	return m, nil
}

// Close closes the connection.
func (m *Conn) Close() error {
	select {
	case <-m.closed:
	default:
		close(m.closed)
	}
	return m.conn.Close()
}

// Connected reports whether the bus connection is still up (false after
// the bus dropped it, e.g. dbus-daemon restarted, or after Close).
func (m *Conn) Connected() bool { return m.conn.Connected() }

func (m *Conn) mgr() dbus.BusObject { return m.conn.Object(busName, mgrPath) }

func (m *Conn) dispatch() {
	for {
		select {
		case <-m.closed:
			return
		case s, ok := <-m.sigs:
			if !ok {
				return
			}
			m.handle(s)
		}
	}
}

func (m *Conn) handle(s *dbus.Signal) {
	switch s.Name {
	case mgrIface + ".JobRemoved":
		if len(s.Body) < 4 {
			return
		}
		job, _ := s.Body[1].(dbus.ObjectPath)
		unit, _ := s.Body[2].(string)
		result, _ := s.Body[3].(string)
		m.mu.Lock()
		for _, w := range m.watchers {
			if w.names[unit] {
				w.send(Event{Kind: EventJob, Unit: unit, Result: result})
			}
		}
		if ch, ok := m.waiters[job]; ok {
			delete(m.waiters, job)
			ch <- result
		} else {
			m.finished[job] = result
			m.order = append(m.order, job)
			for len(m.order) > maxFinished {
				delete(m.finished, m.order[0])
				m.order = m.order[1:]
			}
		}
		m.mu.Unlock()
	case mgrIface + ".UnitFilesChanged":
		m.mu.Lock()
		for _, w := range m.watchers {
			w.send(Event{Kind: EventUnitFiles})
		}
		m.mu.Unlock()
	case propIface + ".PropertiesChanged":
		if len(s.Body) < 2 {
			return
		}
		iface, _ := s.Body[0].(string)
		props, _ := s.Body[1].(map[string]dbus.Variant)
		if iface != unitIface {
			return
		}
		ev := Event{Kind: EventChanged}
		if v, ok := props["ActiveState"]; ok {
			ev.ActiveState, _ = v.Value().(string)
		}
		if v, ok := props["SubState"]; ok {
			ev.SubState, _ = v.Value().(string)
		}
		if ev.ActiveState == "" && ev.SubState == "" {
			return
		}
		m.mu.Lock()
		for _, w := range m.watchers {
			if name, ok := w.paths[s.Path]; ok {
				ev.Unit = name
				w.send(ev)
			}
		}
		m.mu.Unlock()
	}
}

// job runs a Manager method that returns a job path and waits for its result.
func (m *Conn) job(ctx context.Context, method string, args ...any) (JobResult, error) {
	var job dbus.ObjectPath
	if err := m.mgr().CallWithContext(ctx, mgrIface+"."+method, 0, args...).Store(&job); err != nil {
		return "", mapErr(method, err)
	}
	ch := make(chan string, 1)
	m.mu.Lock()
	if r, ok := m.finished[job]; ok {
		delete(m.finished, job) // its order entry ages out on its own
		m.mu.Unlock()
		return jobResult(method, args, r)
	}
	m.waiters[job] = ch
	m.mu.Unlock()
	t := time.NewTimer(m.timeout)
	defer t.Stop()
	select {
	case r := <-ch:
		return jobResult(method, args, r)
	case <-m.closed:
		m.forget(job)
		return "", &UnitError{Failed, fmt.Sprintf("%s: dbus connection closed", method)}
	case <-ctx.Done():
		m.forget(job)
		return "", ctx.Err()
	case <-t.C:
		m.forget(job)
		return "", &UnitError{Failed, fmt.Sprintf("%s: job %s timed out", method, job)}
	}
}

func (m *Conn) forget(job dbus.ObjectPath) {
	m.mu.Lock()
	delete(m.waiters, job)
	m.mu.Unlock()
}

func jobResult(method string, args []any, r string) (JobResult, error) {
	if r == "done" {
		return JobResult(r), nil
	}
	unit := ""
	if len(args) > 0 {
		unit, _ = args[0].(string)
	}
	return JobResult(r), &UnitError{Failed, fmt.Sprintf("%s %s: job result %q", method, unit, r)}
}

// Reload reloads unit files (Manager.Reload).
func (m *Conn) Reload(ctx context.Context) error {
	return mapErr("Reload", m.mgr().CallWithContext(ctx, mgrIface+".Reload", 0).Err)
}

// Start starts a unit and waits for the job.
func (m *Conn) Start(ctx context.Context, unit string) (JobResult, error) {
	return m.job(ctx, "StartUnit", unit, "replace")
}

// Stop stops a unit and waits for the job.
func (m *Conn) Stop(ctx context.Context, unit string) (JobResult, error) {
	return m.job(ctx, "StopUnit", unit, "replace")
}

// Restart restarts a unit and waits for the job.
func (m *Conn) Restart(ctx context.Context, unit string) (JobResult, error) {
	return m.job(ctx, "RestartUnit", unit, "replace")
}

// ReloadUnit reloads a unit (its ExecReload=) and waits for the job.
func (m *Conn) ReloadUnit(ctx context.Context, unit string) (JobResult, error) {
	return m.job(ctx, "ReloadUnit", unit, "replace")
}

// ReloadOrRestart reloads or restarts a unit and waits for the job.
func (m *Conn) ReloadOrRestart(ctx context.Context, unit string) (JobResult, error) {
	return m.job(ctx, "ReloadOrRestartUnit", unit, "replace")
}

// Enable enables a unit file (EnableUnitFiles, persistent, force) and reloads.
func (m *Conn) Enable(ctx context.Context, unit string) error {
	var carries bool
	var changes [][]any
	if err := m.mgr().CallWithContext(ctx, mgrIface+".EnableUnitFiles", 0, []string{unit}, false, true).Store(&carries, &changes); err != nil {
		return mapErr("EnableUnitFiles", err)
	}
	return m.Reload(ctx)
}

// Disable disables a unit file and reloads.
func (m *Conn) Disable(ctx context.Context, unit string) error {
	var changes [][]any
	if err := m.mgr().CallWithContext(ctx, mgrIface+".DisableUnitFiles", 0, []string{unit}, false).Store(&changes); err != nil {
		return mapErr("DisableUnitFiles", err)
	}
	return m.Reload(ctx)
}

func (m *Conn) unitPath(ctx context.Context, unit string) (dbus.ObjectPath, error) {
	var p dbus.ObjectPath
	if err := m.mgr().CallWithContext(ctx, mgrIface+".LoadUnit", 0, unit).Store(&p); err != nil {
		return "", mapErr("LoadUnit", err)
	}
	return p, nil
}

func str(m map[string]dbus.Variant, k string) string {
	s, _ := m[k].Value().(string)
	return s
}

// Status returns structured unit properties (LoadUnit + GetAll).
func (m *Conn) Status(ctx context.Context, unit string) (UnitStatus, error) {
	p, err := m.unitPath(ctx, unit)
	if err != nil {
		return UnitStatus{}, err
	}
	obj := m.conn.Object(busName, p)
	var up map[string]dbus.Variant
	if err := obj.CallWithContext(ctx, propIface+".GetAll", 0, unitIface).Store(&up); err != nil {
		return UnitStatus{}, mapErr("GetAll Unit", err)
	}
	st := UnitStatus{Name: unit, LoadState: str(up, "LoadState"), ActiveState: str(up, "ActiveState"),
		SubState: str(up, "SubState"), UnitFileState: str(up, "UnitFileState"), FragmentPath: str(up, "FragmentPath")}
	st.DropInPaths, _ = up["DropInPaths"].Value().([]string)
	st.CanReload, _ = up["CanReload"].Value().(bool)
	if tb, ok := up["TriggeredBy"].Value().([]string); ok {
		st.TriggeredBy = tb
	}
	if le, ok := up["LoadError"].Value().([]any); ok && len(le) == 2 {
		st.LoadError, _ = le[1].(string)
	}
	if st.LoadState == "not-found" {
		return st, &UnitError{NotFound, "unit " + unit + " not found"}
	}
	if strings.HasSuffix(unit, ".service") {
		if len(st.TriggeredBy) > 0 {
			st.SocketPorts = m.socketPorts(ctx, st.TriggeredBy)
		}
		var sp map[string]dbus.Variant
		if err := obj.CallWithContext(ctx, propIface+".GetAll", 0, svcIface).Store(&sp); err == nil {
			st.MainPID, _ = sp["MainPID"].Value().(uint32)
			st.NRestarts, _ = sp["NRestarts"].Value().(uint32)
			st.ExecMainStatus, _ = sp["ExecMainStatus"].Value().(int32)
			st.User = str(sp, "User")
			st.Group = str(sp, "Group")
			st.WorkingDir = str(sp, "WorkingDirectory")
			st.ExecStart = execStart(sp["ExecStart"])
			st.ReloadedUsec = execStarted(sp["ExecReload"])
			for k, v := range map[string]*uint64{"CPUUsageNSec": &st.CPUUsageNSec, "MemoryCurrent": &st.MemoryCurrent, "MemoryMax": &st.MemoryMax,
				"TasksCurrent": &st.TasksCurrent, "IOReadBytes": &st.IOReadBytes, "IOWriteBytes": &st.IOWriteBytes} {
				*v = math.MaxUint64
				if n, ok := sp[k].Value().(uint64); ok {
					*v = n
				}
			}
		}
	}
	return st, nil
}

const socketIface = "org.freedesktop.systemd1.Socket"

// socketPorts extracts unique TCP Stream ports from triggered .socket units.
func (m *Conn) socketPorts(ctx context.Context, triggeredBy []string) []int {
	seen := map[int]bool{}
	var out []int
	for _, u := range triggeredBy {
		if !strings.HasSuffix(u, ".socket") {
			continue
		}
		p, err := m.unitPath(ctx, u)
		if err != nil {
			continue
		}
		var sp map[string]dbus.Variant
		if err := m.conn.Object(busName, p).CallWithContext(ctx, propIface+".GetAll", 0, socketIface).Store(&sp); err != nil {
			continue
		}
		rows, ok := sp["Listen"].Value().([][]string)
		if !ok {
			continue
		}
		for _, row := range rows {
			if len(row) < 2 || row[0] != "Stream" {
				continue
			}
			if port := parseListenPort(row[1]); port > 0 && !seen[port] {
				seen[port] = true
				out = append(out, port)
			}
		}
	}
	return out
}

func parseListenPort(addr string) int {
	// Skip unix/abstract sockets.
	if strings.HasPrefix(addr, "/") || strings.HasPrefix(addr, "@") {
		return 0
	}
	s := addr
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		s = s[i+1:]
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 || n > 65535 {
		return 0
	}
	return n
}

// execStart extracts argv of the first ExecStart entry, signature a(sasbttttuii).
func execStart(v dbus.Variant) []string {
	rows, ok := v.Value().([][]any)
	if !ok || len(rows) == 0 || len(rows[0]) < 2 {
		return nil
	}
	argv, _ := rows[0][1].([]string)
	return argv
}

// execStarted is the latest start time (realtime µs) of any entry of an
// a(sasbttttuii) exec property, 0 when none ever ran.
func execStarted(v dbus.Variant) uint64 {
	rows, _ := v.Value().([][]any)
	var last uint64
	for _, r := range rows {
		if len(r) < 4 {
			continue
		}
		if t, ok := r[3].(uint64); ok && t > last {
			last = t
		}
	}
	return last
}

// List returns loaded units and unit files matching pattern.
func (m *Conn) List(ctx context.Context, pattern string) ([]UnitListEntry, error) {
	var units [][]any
	if err := m.mgr().CallWithContext(ctx, mgrIface+".ListUnitsByPatterns", 0, []string{}, []string{pattern}).Store(&units); err != nil {
		return nil, mapErr("ListUnitsByPatterns", err)
	}
	var files [][]any
	if err := m.mgr().CallWithContext(ctx, mgrIface+".ListUnitFilesByPatterns", 0, []string{}, []string{pattern}).Store(&files); err != nil {
		return nil, mapErr("ListUnitFilesByPatterns", err)
	}
	fileState := map[string]string{}
	for _, f := range files {
		if len(f) < 2 {
			continue
		}
		p, _ := f[0].(string)
		s, _ := f[1].(string)
		fileState[p[strings.LastIndexByte(p, '/')+1:]] = s
	}
	seen := map[string]bool{}
	var out []UnitListEntry
	for _, u := range units {
		if len(u) < 5 {
			continue
		}
		name, _ := u[0].(string)
		load, _ := u[2].(string)
		if load == "not-found" && fileState[name] == "" {
			continue
		}
		active, _ := u[3].(string)
		sub, _ := u[4].(string)
		seen[name] = true
		out = append(out, UnitListEntry{Name: name, ActiveState: active, SubState: sub, FileState: fileState[name]})
	}
	for name, s := range fileState {
		if !seen[name] && !strings.Contains(name, "@.") {
			out = append(out, UnitListEntry{Name: name, ActiveState: "inactive", SubState: "dead", FileState: s})
		}
	}
	return out, nil
}

// Watch subscribes to state changes of units until ctx ends: PropertiesChanged
// and JobRemoved of the given units, and the manager-wide UnitFilesChanged.
func (m *Conn) Watch(ctx context.Context, units []string) (<-chan Event, error) {
	w := &watcher{paths: map[dbus.ObjectPath]string{}, names: map[string]bool{}, ch: make(chan Event, 128)}
	var opts [][]dbus.MatchOption
	for _, u := range units {
		p := objectPath(u)
		w.paths[p] = u
		w.names[u] = true
		o := []dbus.MatchOption{dbus.WithMatchObjectPath(p), dbus.WithMatchInterface(propIface), dbus.WithMatchMember("PropertiesChanged")}
		if err := m.conn.AddMatchSignalContext(ctx, o...); err != nil {
			return nil, mapErr("AddMatch", err)
		}
		opts = append(opts, o)
	}
	m.mu.Lock()
	id := m.nextW
	m.nextW++
	m.watchers[id] = w
	m.mu.Unlock()
	go func() {
		select {
		case <-ctx.Done():
		case <-m.closed:
		}
		m.mu.Lock()
		delete(m.watchers, id)
		close(w.ch)
		m.mu.Unlock()
		for _, o := range opts {
			_ = m.conn.RemoveMatchSignal(o...)
		}
	}()
	return w.ch, nil
}

// transientProp is one property of a transient unit.
type transientProp struct {
	Name  string
	Value dbus.Variant
}

// startTransient starts the transient unit name of the given type
// running argv with env, plus props, and waits for its start job (for a
// oneshot: for the command to end).
func (m *Conn) startTransient(ctx context.Context, name, typ string, argv, env []string, props ...transientProp) (JobResult, error) {
	type execCmd struct {
		Path          string
		Args          []string
		IgnoreFailure bool // the "-" prefix; false so a non-zero exit fails the job
	}
	all := append([]transientProp{
		{"Description", dbus.MakeVariant("airctl transient " + name)},
		{"Type", dbus.MakeVariant(typ)},
		{"ExecStart", dbus.MakeVariant([]execCmd{{argv[0], argv, false}})},
		{"Environment", dbus.MakeVariant(env)},
	}, props...)
	aux := []struct {
		Name  string
		Props []transientProp
	}{}
	return m.job(ctx, "StartTransientUnit", name, "fail", all, aux)
}

// StartTransient starts argv as a long-running transient service
// (Type=exec: the job is done once the program runs) in dir as uid:gid,
// its output appended to stdout and stderr ("" = the journal).
func (m *Conn) StartTransient(ctx context.Context, name string, argv []string, dir string, uid, gid uint32, env []string, stdout, stderr string) error {
	props := []transientProp{
		{"User", dbus.MakeVariant(strconv.FormatUint(uint64(uid), 10))},
		{"Group", dbus.MakeVariant(strconv.FormatUint(uint64(gid), 10))},
		{"WorkingDirectory", dbus.MakeVariant(dir)},
	}
	if stdout != "" {
		props = append(props, transientProp{"StandardOutputFileToAppend", dbus.MakeVariant(stdout)})
	}
	if stderr != "" {
		props = append(props, transientProp{"StandardErrorFileToAppend", dbus.MakeVariant(stderr)})
	}
	_, err := m.startTransient(ctx, name, "exec", argv, env, props...)
	return err
}

// RunTransient runs argv as a transient oneshot service and waits for it.
// It returns the job result and the main process exit status.
func (m *Conn) RunTransient(ctx context.Context, name string, argv []string, env []string) (JobResult, int32, error) {
	res, err := m.startTransient(ctx, name, "oneshot", argv, env, transientProp{"NoNewPrivileges", dbus.MakeVariant(false)})
	if err == nil {
		return res, 0, nil
	}
	var code int32 = -1
	if st, serr := m.Status(ctx, name); serr == nil {
		code = st.ExecMainStatus
	}
	_ = m.mgr().CallWithContext(ctx, mgrIface+".ResetFailedUnit", 0, name).Err
	return res, code, err
}

func objectPath(unit string) dbus.ObjectPath {
	var b strings.Builder
	b.WriteString(unitNS + "/")
	for i := 0; i < len(unit); i++ {
		c := unit[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9' && i > 0) {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "_%02x", c)
		}
	}
	return dbus.ObjectPath(b.String())
}

// ResetFailed clears a unit's failed state and start-rate counter.
func (m *Conn) ResetFailed(ctx context.Context, unit string) error {
	if err := m.mgr().CallWithContext(ctx, mgrIface+".ResetFailedUnit", 0, unit).Err; err != nil {
		return mapErr("ResetFailedUnit", err)
	}
	return nil
}
