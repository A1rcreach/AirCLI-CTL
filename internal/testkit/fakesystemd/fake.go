// Package fakesystemd runs a private dbus-daemon and exports a fake
// org.freedesktop.systemd1 with the subset of the Manager API airctl uses.
// It deliberately emits JobRemoved before replying to job calls so the
// adapter's early-result path is exercised.
package fakesystemd

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/execx"
	"github.com/godbus/dbus/v5"
)

const (
	busName  = "org.freedesktop.systemd1"
	mgrPath  = dbus.ObjectPath("/org/freedesktop/systemd1")
	mgrIface = "org.freedesktop.systemd1.Manager"
)

// Unit is a fake unit.
type Unit struct {
	Name        string
	Active      string
	Sub         string
	FileState   string
	ExecStatus  int32
	FailStart   bool // StartUnit job result "failed"
	User, Group string
	DropIns     []string
	CanReload   bool   // the unit has ExecReload=
	LoadError   string // why the unit failed to load ("" = it loaded)
}

// Fake is the fake manager.
type Fake struct {
	Addr string
	conn *dbus.Conn

	mu       sync.Mutex
	Units    map[string]*Unit
	Calls    []string
	Reloads  int
	nextJob  int
	exported map[dbus.ObjectPath]bool
}

// Start launches a private bus and the fake; it is torn down with t.
func Start(t testing.TB) *Fake {
	t.Helper()
	dir := t.TempDir()
	sock := filepath.Join(dir, "bus.sock")
	conf := filepath.Join(dir, "bus.conf")
	cfg := fmt.Sprintf(`<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig><type>session</type><listen>unix:path=%s</listen><auth>EXTERNAL</auth>
<policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/><allow user="*"/></policy></busconfig>`, sock)
	if err := os.WriteFile(conf, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	bus, err := execx.Start(context.Background(), []string{"/usr/bin/dbus-daemon", "--nofork", "--nopidfile", "--config-file=" + conf}, execx.Options{})
	if err != nil {
		t.Skipf("dbus-daemon unavailable: %v", err)
	}
	t.Cleanup(bus.Stop)
	addr := "unix:path=" + sock
	var conn *dbus.Conn
	for i := 0; i < 100; i++ {
		if conn, err = dbus.Connect(addr); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("connect private bus: %v", err)
	}
	f := &Fake{Addr: addr, conn: conn, Units: map[string]*Unit{}, exported: map[dbus.ObjectPath]bool{}}
	if err := conn.Export(&manager{f}, mgrPath, mgrIface); err != nil {
		t.Fatal(err)
	}
	if r, err := conn.RequestName(busName, dbus.NameFlagDoNotQueue); err != nil || r != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("request name: %v %v", r, err)
	}
	t.Cleanup(func() { conn.Close() })
	return f
}

// Add registers a unit.
func (f *Fake) Add(u *Unit) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if u.Active == "" {
		u.Active, u.Sub = "inactive", "dead"
	}
	if u.FileState == "" {
		u.FileState = "disabled"
	}
	f.Units[u.Name] = u
	f.export(u.Name)
}

// Get returns a copy of a unit's state.
func (f *Fake) Get(name string) (Unit, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.Units[name]
	if !ok {
		return Unit{}, false
	}
	return *u, true
}

// CallLog returns the calls received so far.
func (f *Fake) CallLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.Calls...)
}

func (f *Fake) export(name string) {
	p := objectPath(name)
	if f.exported[p] {
		return
	}
	f.exported[p] = true
	_ = f.conn.Export(&props{f, name}, p, "org.freedesktop.DBus.Properties")
}

func objectPath(unit string) dbus.ObjectPath {
	var b strings.Builder
	b.WriteString("/org/freedesktop/systemd1/unit/")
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

type manager struct{ f *Fake }

func noSuchUnit(name string) *dbus.Error {
	return dbus.NewError("org.freedesktop.systemd1.NoSuchUnit", []any{"Unit " + name + " not found."})
}

func (m *manager) log(s string) { m.f.Calls = append(m.f.Calls, s) }

func (m *manager) Subscribe() *dbus.Error { return nil }

func (m *manager) Reload() *dbus.Error {
	m.f.mu.Lock()
	defer m.f.mu.Unlock()
	m.log("Reload")
	m.f.Reloads++
	return nil
}

// jobFor changes state, emits PropertiesChanged and JobRemoved, then returns.
func (m *manager) jobFor(method, name string, change func(u *Unit) string) (dbus.ObjectPath, *dbus.Error) {
	m.f.mu.Lock()
	m.log(method + " " + name)
	u, ok := m.f.Units[name]
	if !ok {
		m.f.mu.Unlock()
		return "", noSuchUnit(name)
	}
	m.f.nextJob++
	job := dbus.ObjectPath(fmt.Sprintf("/org/freedesktop/systemd1/job/%d", m.f.nextJob))
	id := uint32(m.f.nextJob)
	result := change(u)
	active, sub := u.Active, u.Sub
	m.f.mu.Unlock()
	_ = m.f.conn.Emit(objectPath(name), "org.freedesktop.DBus.Properties.PropertiesChanged", "org.freedesktop.systemd1.Unit",
		map[string]dbus.Variant{"ActiveState": dbus.MakeVariant(active), "SubState": dbus.MakeVariant(sub)}, []string{})
	_ = m.f.conn.Emit(mgrPath, mgrIface+".JobRemoved", id, job, name, result)
	time.Sleep(5 * time.Millisecond) // let the signal overtake the reply
	return job, nil
}

func start(u *Unit) string {
	if u.FailStart {
		u.Active, u.Sub = "failed", "failed"
		return "failed"
	}
	u.Active, u.Sub = "active", "running"
	return "done"
}

func (m *manager) StartUnit(name, mode string) (dbus.ObjectPath, *dbus.Error) {
	return m.jobFor("StartUnit", name, start)
}

func (m *manager) StopUnit(name, mode string) (dbus.ObjectPath, *dbus.Error) {
	return m.jobFor("StopUnit", name, func(u *Unit) string { u.Active, u.Sub = "inactive", "dead"; return "done" })
}

func (m *manager) RestartUnit(name, mode string) (dbus.ObjectPath, *dbus.Error) {
	return m.jobFor("RestartUnit", name, start)
}

// ReloadUnit reloads a unit that has a reload command; others answer
// systemd's JobTypeNotApplicable.
func (m *manager) ReloadUnit(name, mode string) (dbus.ObjectPath, *dbus.Error) {
	m.f.mu.Lock()
	u, ok := m.f.Units[name]
	can := ok && u.CanReload
	m.f.mu.Unlock()
	if ok && !can {
		return "", dbus.NewError("org.freedesktop.systemd1.JobTypeNotApplicable", []any{"Job type reload is not applicable for unit " + name + "."})
	}
	return m.jobFor("ReloadUnit", name, func(u *Unit) string { return "done" })
}

func (m *manager) ReloadOrRestartUnit(name, mode string) (dbus.ObjectPath, *dbus.Error) {
	return m.jobFor("ReloadOrRestartUnit", name, start)
}

type change struct{ Type, File, Dest string }

func (m *manager) EnableUnitFiles(files []string, runtime, force bool) (bool, []change, *dbus.Error) {
	m.f.mu.Lock()
	defer m.f.mu.Unlock()
	var out []change
	for _, n := range files {
		m.log("EnableUnitFiles " + n)
		u, ok := m.f.Units[n]
		if !ok {
			return false, nil, noSuchUnit(n)
		}
		u.FileState = "enabled"
		out = append(out, change{"symlink", "/etc/systemd/system/multi-user.target.wants/" + n, "/etc/systemd/system/" + n})
	}
	_ = m.f.conn.Emit(mgrPath, mgrIface+".UnitFilesChanged")
	return true, out, nil
}

func (m *manager) DisableUnitFiles(files []string, runtime bool) ([]change, *dbus.Error) {
	m.f.mu.Lock()
	defer m.f.mu.Unlock()
	var out []change
	for _, n := range files {
		m.log("DisableUnitFiles " + n)
		if u, ok := m.f.Units[n]; ok {
			u.FileState = "disabled"
			out = append(out, change{"unlink", "/etc/systemd/system/multi-user.target.wants/" + n, ""})
		}
	}
	_ = m.f.conn.Emit(mgrPath, mgrIface+".UnitFilesChanged")
	return out, nil
}

func (m *manager) LoadUnit(name string) (dbus.ObjectPath, *dbus.Error) {
	m.f.mu.Lock()
	defer m.f.mu.Unlock()
	if _, ok := m.f.Units[name]; !ok {
		m.f.Units[name] = &Unit{Name: name, Active: "inactive", Sub: "dead", FileState: ""}
		m.f.Units[name].ExecStatus = -2 // marks "not-found"
		m.f.export(name)
	}
	return objectPath(name), nil
}

func (m *manager) ResetFailedUnit(name string) *dbus.Error {
	m.f.mu.Lock()
	defer m.f.mu.Unlock()
	m.log("ResetFailedUnit " + name)
	return nil
}

type unitRow struct {
	Name, Desc, Load, Active, Sub, Following string
	Path                                     dbus.ObjectPath
	JobID                                    uint32
	JobType                                  string
	JobPath                                  dbus.ObjectPath
}

func match(pattern, name string) bool {
	ok, _ := filepath.Match(pattern, name)
	return ok
}

func (m *manager) ListUnitsByPatterns(states, patterns []string) ([]unitRow, *dbus.Error) {
	m.f.mu.Lock()
	defer m.f.mu.Unlock()
	var out []unitRow
	for _, u := range m.f.Units {
		if u.ExecStatus == -2 || (len(patterns) > 0 && !match(patterns[0], u.Name)) {
			continue
		}
		out = append(out, unitRow{Name: u.Name, Load: "loaded", Active: u.Active, Sub: u.Sub, Path: objectPath(u.Name), JobPath: "/"})
	}
	return out, nil
}

type fileRow struct{ Path, State string }

func (m *manager) ListUnitFilesByPatterns(states, patterns []string) ([]fileRow, *dbus.Error) {
	m.f.mu.Lock()
	defer m.f.mu.Unlock()
	var out []fileRow
	for _, u := range m.f.Units {
		if u.ExecStatus == -2 || u.FileState == "" || (len(patterns) > 0 && !match(patterns[0], u.Name)) {
			continue
		}
		out = append(out, fileRow{"/etc/systemd/system/" + u.Name, u.FileState})
	}
	return out, nil
}

type tprop struct {
	Name  string
	Value dbus.Variant
}

type auxUnit struct {
	Name  string
	Props []tprop
}

func (m *manager) StartTransientUnit(name, mode string, props []tprop, aux []auxUnit) (dbus.ObjectPath, *dbus.Error) {
	m.f.mu.Lock()
	var argv []string
	long := false // Type=exec: it keeps running after the job
	for _, p := range props {
		switch p.Name {
		case "ExecStart":
			if rows, ok := p.Value.Value().([][]any); ok && len(rows) > 0 {
				argv, _ = rows[0][1].([]string)
			}
		case "Type":
			long = p.Value.Value() == "exec"
		}
	}
	m.log("StartTransientUnit " + name + " " + strings.Join(argv, " "))
	u := &Unit{Name: name, Active: "inactive", Sub: "dead"}
	if len(argv) > 0 && strings.Contains(argv[len(argv)-1], "fail") {
		u.FailStart = true
		u.ExecStatus = 100
	}
	m.f.Units[name] = u
	m.f.export(name)
	m.f.mu.Unlock()
	return m.jobFor("transient", name, func(u *Unit) string {
		if u.FailStart {
			u.Active, u.Sub = "failed", "failed"
			return "failed"
		}
		if long {
			u.Active, u.Sub = "active", "running"
		} else {
			u.Active, u.Sub = "inactive", "dead"
		}
		return "done"
	})
}

// loadError is systemd's LoadError property, (ss): an error name and
// its message, both empty for a loaded unit.
type loadError struct{ Name, Message string }

func loadErrorName(msg string) string {
	if msg == "" {
		return ""
	}
	return "org.freedesktop.systemd1.BadSetting"
}

type props struct {
	f    *Fake
	name string
}

func (p *props) GetAll(iface string) (map[string]dbus.Variant, *dbus.Error) {
	p.f.mu.Lock()
	defer p.f.mu.Unlock()
	u, ok := p.f.Units[p.name]
	if !ok {
		return nil, noSuchUnit(p.name)
	}
	switch iface {
	case "org.freedesktop.systemd1.Unit":
		load := "loaded"
		if u.ExecStatus == -2 {
			load = "not-found"
		}
		return map[string]dbus.Variant{
			"Id": dbus.MakeVariant(u.Name), "LoadState": dbus.MakeVariant(load),
			"ActiveState": dbus.MakeVariant(u.Active), "SubState": dbus.MakeVariant(u.Sub),
			"UnitFileState": dbus.MakeVariant(u.FileState), "FragmentPath": dbus.MakeVariant("/etc/systemd/system/" + u.Name),
			"DropInPaths": dbus.MakeVariant(append([]string{}, u.DropIns...)),
			"CanReload":   dbus.MakeVariant(u.CanReload),
			"LoadError":   dbus.MakeVariant(loadError{Name: loadErrorName(u.LoadError), Message: u.LoadError}),
		}, nil
	case "org.freedesktop.systemd1.Service":
		type execRow struct {
			Path           string
			Argv           []string
			Ignore         bool
			T1, T2, T3, T4 uint64
			PID            uint32
			Code, Status   int32
		}
		// the counters of a running service (systemd's "not kept" is
		// the maximal value)
		cpu, mem, tasks, rd, wr := uint64(math.MaxUint64), uint64(math.MaxUint64), uint64(math.MaxUint64), uint64(math.MaxUint64), uint64(math.MaxUint64)
		if u.Active == "active" {
			cpu, mem, tasks, rd, wr = 2_000_000_000, 16<<20, 2, 8192, 1024
		}
		return map[string]dbus.Variant{
			"CPUUsageNSec": dbus.MakeVariant(cpu), "MemoryCurrent": dbus.MakeVariant(mem), "MemoryMax": dbus.MakeVariant(uint64(math.MaxUint64)),
			"TasksCurrent": dbus.MakeVariant(tasks), "IOReadBytes": dbus.MakeVariant(rd), "IOWriteBytes": dbus.MakeVariant(wr),
			"MainPID": dbus.MakeVariant(uint32(0)), "NRestarts": dbus.MakeVariant(uint32(0)),
			"ExecMainStatus": dbus.MakeVariant(u.ExecStatus), "User": dbus.MakeVariant(u.User), "Group": dbus.MakeVariant(u.Group),
			"WorkingDirectory": dbus.MakeVariant(""),
			"ExecStart":        dbus.MakeVariant([]execRow{{Path: "/bin/true", Argv: []string{"/bin/true"}}}),
		}, nil
	}
	return map[string]dbus.Variant{}, nil
}

func (p *props) Get(iface, prop string) (dbus.Variant, *dbus.Error) {
	all, err := p.GetAll(iface)
	if err != nil {
		return dbus.Variant{}, err
	}
	return all[prop], nil
}
