// Package fakes provides in-memory implementations of the application
// ports for fast unit tests of use cases. Real behavior of the adapters is
// covered by their own tests and by the harness acceptance suite.
package fakes

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/ports"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
)

// ---- Accounts ----

// Accounts is an in-memory passwd/group.
type Accounts struct {
	mu      sync.Mutex
	Users_  map[string]account.User
	Groups_ map[string]*account.Group
	FS      *Files // sudoers drop-ins live here
	nextUID uint32
}

// NewAccounts creates root, ops (uid 1000) and a sudo group.
func NewAccounts(fs *Files) *Accounts {
	a := &Accounts{Users_: map[string]account.User{}, Groups_: map[string]*account.Group{}, FS: fs, nextUID: 1001}
	a.Users_["root"] = account.User{Name: "root", UID: 0, GID: 0, Home: "/root", Shell: "/bin/bash"}
	a.Groups_["root"] = &account.Group{Name: "root", GID: 0}
	a.Users_["ops"] = account.User{Name: "ops", UID: 1000, GID: 1000, Home: "/home/ops", Shell: "/usr/sbin/nologin"}
	a.Groups_["ops"] = &account.Group{Name: "ops", GID: 1000}
	a.Groups_["sudo"] = &account.Group{Name: "sudo", GID: 27}
	a.Groups_["docker"] = &account.Group{Name: "docker", GID: 998}
	return a
}

func nf(what string) error { return fmt.Errorf("%s: %w", what, ports.ErrNotFound) }

// User looks up a user.
func (a *Accounts) User(name string) (account.User, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	u, ok := a.Users_[name]
	if !ok {
		return u, nf(name)
	}
	return u, nil
}

// UserByUID looks up by uid.
func (a *Accounts) UserByUID(uid uint32) (account.User, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, u := range a.Users_ {
		if u.UID == uid {
			return u, nil
		}
	}
	return account.User{}, nf("uid")
}

// Users lists users.
func (a *Accounts) Users() ([]account.User, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []account.User
	for _, u := range a.Users_ {
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Group looks up a group.
func (a *Accounts) Group(name string) (account.Group, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	g, ok := a.Groups_[name]
	if !ok {
		return account.Group{}, nf(name)
	}
	return account.Group{Name: g.Name, GID: g.GID, Members: append([]string(nil), g.Members...)}, nil
}

// Groups lists groups.
func (a *Accounts) Groups() ([]account.Group, error) {
	a.mu.Lock()
	var names []string
	for n := range a.Groups_ {
		names = append(names, n)
	}
	a.mu.Unlock()
	sort.Strings(names)
	var out []account.Group
	for _, n := range names {
		g, _ := a.Group(n)
		out = append(out, g)
	}
	return out, nil
}

// GroupsOf lists a user's groups.
func (a *Accounts) GroupsOf(user string) ([]string, error) {
	u, err := a.User(user)
	if err != nil {
		return nil, err
	}
	gs, _ := a.Groups()
	var out []string
	for _, g := range gs {
		if g.GID == u.GID {
			out = append(out, g.Name)
			continue
		}
		for _, m := range g.Members {
			if m == user {
				out = append(out, g.Name)
			}
		}
	}
	return out, nil
}

// AddUser adds a user directly (test setup).
func (a *Accounts) AddUser(name string, groups ...string) account.User {
	a.mu.Lock()
	uid := a.nextUID
	a.nextUID++
	u := account.User{Name: name, UID: uid, GID: uid, Home: "/home/" + name, Shell: account.LoginShell}
	a.Users_[name] = u
	a.Groups_[name] = &account.Group{Name: name, GID: uid}
	a.mu.Unlock()
	for _, g := range groups {
		_ = a.AddMember(context.Background(), g, name)
	}
	return u
}

// CreateUser creates a user.
func (a *Accounts) CreateUser(ctx context.Context, name string) error {
	if _, err := a.User(name); err == nil {
		return errors.New("exists")
	}
	a.AddUser(name)
	return nil
}

// DeleteUser deletes a user.
func (a *Accounts) DeleteUser(ctx context.Context, name string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.Users_, name)
	delete(a.Groups_, name)
	for _, g := range a.Groups_ {
		g.Members = remove(g.Members, name)
	}
	return nil
}

func remove(list []string, s string) []string {
	var out []string
	for _, x := range list {
		if x != s {
			out = append(out, x)
		}
	}
	return out
}

// SetShell sets a shell.
func (a *Accounts) SetShell(ctx context.Context, name, shell string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	u, ok := a.Users_[name]
	if !ok {
		return nf(name)
	}
	u.Shell = shell
	a.Users_[name] = u
	return nil
}

// CreateGroup creates a group.
func (a *Accounts) CreateGroup(ctx context.Context, name string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.Groups_[name]; ok {
		return errors.New("exists")
	}
	a.Groups_[name] = &account.Group{Name: name, GID: 2000 + uint32(len(a.Groups_))}
	return nil
}

// DeleteGroup deletes a group.
func (a *Accounts) DeleteGroup(ctx context.Context, name string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.Groups_, name)
	return nil
}

// AddMember adds a member.
func (a *Accounts) AddMember(ctx context.Context, group, user string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	g, ok := a.Groups_[group]
	if !ok {
		return nf(group)
	}
	for _, m := range g.Members {
		if m == user {
			return nil
		}
	}
	g.Members = append(g.Members, user)
	return nil
}

// RemoveMember removes a member.
func (a *Accounts) RemoveMember(ctx context.Context, group, user string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if g, ok := a.Groups_[group]; ok {
		g.Members = remove(g.Members, user)
	}
	return nil
}

// SudoersPath returns the drop-in path.
func (a *Accounts) SudoersPath(name string) string { return "/etc/sudoers.d/airctl-" + name }

// ReadSudoers reads a drop-in.
func (a *Accounts) ReadSudoers(name string) ([]byte, bool, error) {
	b, _, err := a.FS.ReadFile(a.SudoersPath(name), 1<<16)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	return b, err == nil, err
}

// WriteSudoers writes a drop-in.
func (a *Accounts) WriteSudoers(ctx context.Context, name string, content []byte) error {
	return a.FS.WriteFile(a.SudoersPath(name), content, 0o440, 0, 0)
}

// RemoveSudoers removes a drop-in.
func (a *Accounts) RemoveSudoers(name string) error { return a.FS.Remove(a.SudoersPath(name)) }

// ---- Files ----

type entry struct {
	data []byte
	info ports.FileInfo
}

// Files is an in-memory filesystem (no symlinks).
type Files struct {
	mu sync.Mutex
	M  map[string]*entry
	// Sealed lists paths AssertSealedChain accepts (default: everything).
	Unsealed map[string]bool
}

// NewFiles creates a filesystem with "/" and the given directories.
func NewFiles(dirs ...string) *Files {
	f := &Files{M: map[string]*entry{"/": {info: ports.FileInfo{IsDir: true, Mode: 0o755}}}, Unsealed: map[string]bool{}}
	for _, d := range dirs {
		cur := "/"
		for _, c := range strings.Split(strings.Trim(d, "/"), "/") {
			cur = path.Join(cur, c)
			if _, ok := f.M[cur]; !ok {
				f.M[cur] = &entry{info: ports.FileInfo{IsDir: true, Mode: 0o755}}
			}
		}
	}
	return f
}

func (f *Files) parentOK(abs string) error {
	p, ok := f.M[path.Dir(abs)]
	if !ok || !p.info.IsDir {
		return &os.PathError{Op: "open", Path: path.Dir(abs), Err: os.ErrNotExist}
	}
	return nil
}

func notExist(p string) error { return &os.PathError{Op: "open", Path: p, Err: os.ErrNotExist} }

// ReadFile reads a file.
func (f *Files) ReadFile(abs string, max int64) ([]byte, ports.FileInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.M[abs]
	if !ok || e.info.IsDir {
		return nil, ports.FileInfo{}, notExist(abs)
	}
	return append([]byte(nil), e.data...), e.info, nil
}

// Stat stats.
func (f *Files) Stat(abs string) (ports.FileInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.M[abs]
	if !ok {
		return ports.FileInfo{}, notExist(abs)
	}
	return e.info, nil
}

// WriteFile writes.
func (f *Files) WriteFile(abs string, data []byte, mode uint32, uid, gid int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.parentOK(abs); err != nil {
		return err
	}
	f.M[abs] = &entry{data: append([]byte(nil), data...), info: ports.FileInfo{Mode: mode, UID: uint32(uid), GID: uint32(gid), Size: int64(len(data))}}
	return nil
}

// CreateExcl creates.
func (f *Files) CreateExcl(abs string, data []byte, mode uint32, uid, gid int) error {
	f.mu.Lock()
	_, exists := f.M[abs]
	f.mu.Unlock()
	if exists {
		return &os.PathError{Op: "create", Path: abs, Err: os.ErrExist}
	}
	return f.WriteFile(abs, data, mode, uid, gid)
}

type writer struct {
	f   *Files
	abs string
	buf bytes.Buffer
	e   *entry
}

func (w *writer) Write(b []byte) (int, error) { return w.buf.Write(b) }
func (w *writer) Close() error {
	w.f.mu.Lock()
	defer w.f.mu.Unlock()
	w.e.data = w.buf.Bytes()
	return nil
}

// OpenCreate opens a new file for writing.
func (f *Files) OpenCreate(abs string, mode uint32, uid, gid int) (io.WriteCloser, error) {
	if err := f.CreateExcl(abs, nil, mode, uid, gid); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return &writer{f: f, abs: abs, e: f.M[abs]}, nil
}

// Rename renames.
func (f *Files) Rename(from, to string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.M[from]
	if !ok {
		return notExist(from)
	}
	delete(f.M, from)
	f.M[to] = e
	return nil
}

// SetOwnerMode changes owner/mode.
func (f *Files) SetOwnerMode(abs string, mode uint32, uid, gid int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.M[abs]
	if !ok {
		return notExist(abs)
	}
	e.info.Mode, e.info.UID, e.info.GID = mode, uint32(uid), uint32(gid)
	return nil
}

// Remove removes a file.
func (f *Files) Remove(abs string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.M, abs)
	return nil
}

func (f *Files) children(abs string) bool {
	for p := range f.M {
		if path.Dir(p) == abs && p != abs {
			return true
		}
	}
	return false
}

// RemoveEmptyDir removes an empty directory.
func (f *Files) RemoveEmptyDir(abs string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.children(abs) {
		return fmt.Errorf("%s: directory not empty", abs)
	}
	delete(f.M, abs)
	return nil
}

// RemoveTree removes a tree.
func (f *Files) RemoveTree(abs string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for p := range f.M {
		if p == abs || strings.HasPrefix(p, abs+"/") {
			delete(f.M, p)
		}
	}
	return nil
}

// EnsureDir creates/fixes a directory.
func (f *Files) EnsureDir(abs string, mode uint32, uid, gid int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.parentOK(abs); err != nil {
		return err
	}
	f.M[abs] = &entry{info: ports.FileInfo{IsDir: true, Mode: mode, UID: uint32(uid), GID: uint32(gid)}}
	return nil
}

// Exists reports existence.
func (f *Files) Exists(abs string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.M[abs]
	return ok, nil
}

type unsafeErr struct{ p string }

func (e *unsafeErr) Error() string   { return "unsafe path " + e.p }
func (e *unsafeErr) AirCode() string { return "AIR-UNSAFE" }

// AssertSealedChain fails for paths in Unsealed.
func (f *Files) AssertSealedChain(abs string) error {
	if f.Unsealed[abs] {
		return &unsafeErr{abs}
	}
	return nil
}

// AssertSealedTree fails for paths in Unsealed.
func (f *Files) AssertSealedTree(abs string) error { return f.AssertSealedChain(abs) }

// ---- Units / UnitFiles ----

// Units is an in-memory systemd.
type Units struct {
	mu      sync.Mutex
	Files   *UnitFiles
	State   map[string]*ports.UnitStatus
	FailOn  map[string]bool // unit → start fails
	Calls   []string
	Reloads int
	// Identity resolves the configured User/Group of a started unit to the
	// uid/gid of its fake main process (nil = 0:0).
	Identity func(user, group string) (uint32, uint32)
	// Procs are the fake main processes of active units.
	Procs   map[uint32]ports.ProcessInfo
	nextPID uint32
}

// NewUnits creates a systemd backed by the unit files.
func NewUnits(uf *UnitFiles) *Units {
	return &Units{Files: uf, State: map[string]*ports.UnitStatus{}, FailOn: map[string]bool{}, Procs: map[uint32]ports.ProcessInfo{}}
}

func (u *Units) st(unit string) *ports.UnitStatus {
	s, ok := u.State[unit]
	if !ok {
		s = &ports.UnitStatus{Name: unit, ActiveState: "inactive", SubState: "dead", UnitFileState: "disabled"}
		u.State[unit] = s
	}
	return s
}

func (u *Units) has(unit string) bool {
	_, _, err := u.Files.Read(unit)
	return err == nil
}

// Reload reloads.
func (u *Units) Reload(ctx context.Context) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.Reloads++
	u.Calls = append(u.Calls, "reload")
	return nil
}

type unitErr struct{ code, msg string }

func (e *unitErr) Error() string   { return e.msg }
func (e *unitErr) AirCode() string { return e.code }
func (e *unitErr) Unwrap() error {
	if e.code == "AIR-NOTFOUND" {
		return ports.ErrNotFound
	}
	return nil
}

func (u *Units) job(verb, unit string, fn func(s *ports.UnitStatus)) (ports.JobResult, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.Calls = append(u.Calls, verb+" "+unit)
	if !u.has(unit) {
		return "", &unitErr{"AIR-NOTFOUND", "unit " + unit + " not found"}
	}
	if verb != "stop" && u.FailOn[unit] {
		s := u.st(unit)
		s.ActiveState, s.SubState = "failed", "failed"
		return "failed", &unitErr{"AIR-UNIT", verb + " " + unit + ": job result failed"}
	}
	fn(u.st(unit))
	return "done", nil
}

func running(s *ports.UnitStatus) { s.ActiveState, s.SubState = "active", "running" }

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
func (u *Units) spawn(unit string, s *ports.UnitStatus) {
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
	u.Procs[s.MainPID] = ports.ProcessInfo{PID: s.MainPID, UID: uid, GID: gid, Unit: unit}
}

// Start starts.
func (u *Units) Start(ctx context.Context, unit string) (ports.JobResult, error) {
	return u.job("start", unit, func(s *ports.UnitStatus) {
		if s.ActiveState != "active" {
			u.spawn(unit, s)
		}
		running(s)
	})
}

// Stop stops.
func (u *Units) Stop(ctx context.Context, unit string) (ports.JobResult, error) {
	return u.job("stop", unit, func(s *ports.UnitStatus) {
		delete(u.Procs, s.MainPID)
		s.ActiveState, s.SubState, s.MainPID = "inactive", "dead", 0
	})
}

// Restart restarts.
func (u *Units) Restart(ctx context.Context, unit string) (ports.JobResult, error) {
	return u.job("restart", unit, func(s *ports.UnitStatus) { u.spawn(unit, s); running(s) })
}

// ReloadOrRestart reloads or restarts.
func (u *Units) ReloadOrRestart(ctx context.Context, unit string) (ports.JobResult, error) {
	return u.job("reload-or-restart", unit, func(s *ports.UnitStatus) {
		if s.ActiveState != "active" {
			u.spawn(unit, s)
		}
		running(s)
	})
}

// Enable enables.
func (u *Units) Enable(ctx context.Context, unit string) error {
	_, err := u.job("enable", unit, func(s *ports.UnitStatus) { s.UnitFileState = "enabled" })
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
func (u *Units) Status(ctx context.Context, unit string) (ports.UnitStatus, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.has(unit) {
		if s, ok := u.State[unit]; ok && s.ActiveState == "active" {
			return *s, nil
		}
		return ports.UnitStatus{Name: unit, LoadState: "not-found"}, &unitErr{"AIR-NOTFOUND", "unit " + unit + " not found"}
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
func (u *Units) List(ctx context.Context, pattern string) ([]ports.UnitListEntry, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	var out []ports.UnitListEntry
	for _, n := range u.Files.names() {
		if ok, _ := path.Match(pattern, n); ok {
			s := u.st(n)
			out = append(out, ports.UnitListEntry{Name: n, ActiveState: s.ActiveState, SubState: s.SubState, FileState: s.UnitFileState})
		}
	}
	return out, nil
}

// Watch returns a channel closed with ctx.
func (u *Units) Watch(ctx context.Context, units []string) (<-chan ports.UnitEvent, error) {
	ch := make(chan ports.UnitEvent)
	go func() { <-ctx.Done(); close(ch) }()
	return ch, nil
}

// RunTransient records the call and fails when argv mentions "fail".
func (u *Units) RunTransient(ctx context.Context, name string, argv []string, env []string) (ports.JobResult, int32, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.Calls = append(u.Calls, "transient "+name+" "+strings.Join(argv, " "))
	if strings.Contains(strings.Join(argv, " "), "fail") {
		return "failed", 100, &unitErr{"AIR-UNIT", "failed"}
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

// ---- Dropped ----

// Dropped keeps authorized_keys per home in memory.
type Dropped struct {
	mu    sync.Mutex
	Keys  map[string]string // home → content
	Tars  []string
	Calls []string
}

// NewDropped creates an empty key store.
func NewDropped() *Dropped { return &Dropped{Keys: map[string]string{}} }

// ReadKeys reads keys.
func (d *Dropped) ReadKeys(ctx context.Context, c ports.Cred, home string) (string, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.Calls = append(d.Calls, fmt.Sprintf("read %d %s", c.Uid, home))
	s, ok := d.Keys[home]
	return s, ok, nil
}

// WriteKeys writes keys.
func (d *Dropped) WriteKeys(ctx context.Context, c ports.Cred, home, content string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if c.Uid == 0 {
		return errors.New("refusing uid 0")
	}
	d.Calls = append(d.Calls, fmt.Sprintf("write %d %s", c.Uid, home))
	d.Keys[home] = content
	return nil
}

// Tar writes a fake archive.
func (d *Dropped) Tar(ctx context.Context, c ports.Cred, dir string, out io.Writer) error {
	d.mu.Lock()
	d.Tars = append(d.Tars, fmt.Sprintf("%d:%s", c.Uid, dir))
	d.mu.Unlock()
	_, err := out.Write([]byte("tar of " + dir))
	return err
}

// ---- small ports ----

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
	Listen []ports.Listener
}

// Process returns the fake main process pid.
func (p *Procs) Process(pid uint32) (ports.ProcessInfo, error) {
	p.Units.mu.Lock()
	defer p.Units.mu.Unlock()
	pi, ok := p.Units.Procs[pid]
	if !ok {
		return pi, nf("process")
	}
	return pi, nil
}

// Listeners returns Listen.
func (p *Procs) Listeners() ([]ports.Listener, error) { return p.Listen, nil }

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

// Anchor records anchors.
type Anchor struct{ Seq int64 }

// Write records the head.
func (a *Anchor) Write(seq int64, hash string) error { a.Seq = seq; return nil }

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
	_ ports.Accounts   = (*Accounts)(nil)
	_ ports.Files      = (*Files)(nil)
	_ ports.Units      = (*Units)(nil)
	_ ports.UnitFiles  = (*UnitFiles)(nil)
	_ ports.Dropped    = (*Dropped)(nil)
	_ ports.KeyGen     = (*KeyGen)(nil)
	_ ports.Ports      = (*Ports)(nil)
	_ ports.Containers = (*Containers)(nil)
	_ ports.Processes  = (*Procs)(nil)
	_ ports.Packages   = (*Packages)(nil)
	_ ports.Anchor     = (*Anchor)(nil)
	_ ports.Sshd       = (*Sshd)(nil)
)
