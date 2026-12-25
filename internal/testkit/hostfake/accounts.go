// Package fakes provides in-memory implementations of the application
// ports for fast unit tests of use cases. Real behavior of the adapters is
// covered by their own tests and by the harness acceptance suite.
package hostfake

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Accounts is an in-memory passwd/group.
type Accounts struct {
	mu        sync.Mutex
	sudoersMu sync.Mutex
	Users_    map[string]spi.User
	Groups_   map[string]*spi.Group
	FS        *Files // sudoers drop-ins live here
	// BeforeSudoersUnlink, when set, runs inside RemoveSudoersIf after the
	// drop decision and before the unlink, while sudoersMu is held. Tests
	// use it to hold the conditional delete open.
	BeforeSudoersUnlink func(name string)
	nextUID             uint32
}

// NewAccounts creates root, ops (uid 1000) and a sudo group.
func NewAccounts(fs *Files) *Accounts {
	a := &Accounts{Users_: map[string]spi.User{}, Groups_: map[string]*spi.Group{}, FS: fs, nextUID: 1001}
	a.Users_["root"] = spi.User{Name: "root", UID: 0, GID: 0, Home: "/root", Shell: "/bin/bash"}
	a.Groups_["root"] = &spi.Group{Name: "root", GID: 0}
	a.Users_["ops"] = spi.User{Name: "ops", UID: 1000, GID: 1000, Home: "/home/ops", Shell: "/usr/sbin/nologin"}
	a.Groups_["ops"] = &spi.Group{Name: "ops", GID: 1000}
	a.Groups_["sudo"] = &spi.Group{Name: "sudo", GID: 27}
	a.Groups_["docker"] = &spi.Group{Name: "docker", GID: 998}
	return a
}

func nf(what string) error { return fmt.Errorf("%s: %w", what, fault.NotFound) }

// User looks up a user.
func (a *Accounts) User(name string) (spi.User, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	u, ok := a.Users_[name]
	if !ok {
		return u, nf(name)
	}
	return u, nil
}

// UserByUID looks up by uid.
func (a *Accounts) UserByUID(uid uint32) (spi.User, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, u := range a.Users_ {
		if u.UID == uid {
			return u, nil
		}
	}
	return spi.User{}, nf("uid")
}

// Users lists users.
func (a *Accounts) Users() ([]spi.User, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []spi.User
	for _, u := range a.Users_ {
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Group looks up a group.
func (a *Accounts) Group(name string) (spi.Group, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	g, ok := a.Groups_[name]
	if !ok {
		return spi.Group{}, nf(name)
	}
	return spi.Group{Name: g.Name, GID: g.GID, Members: append([]string(nil), g.Members...)}, nil
}

// Groups lists groups.
func (a *Accounts) Groups() ([]spi.Group, error) {
	a.mu.Lock()
	var names []string
	for n := range a.Groups_ {
		names = append(names, n)
	}
	a.mu.Unlock()
	sort.Strings(names)
	var out []spi.Group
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
func (a *Accounts) AddUser(name string, groups ...string) spi.User {
	a.mu.Lock()
	uid := a.nextUID
	a.nextUID++
	u := spi.User{Name: name, UID: uid, GID: uid, Home: "/home/" + name, Shell: validate.LoginShell}
	a.Users_[name] = u
	a.Groups_[name] = &spi.Group{Name: name, GID: uid}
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

// CreateSystemUser creates a service account (uid below 1000, nologin).
func (a *Accounts) CreateSystemUser(ctx context.Context, name string) error {
	if _, err := a.User(name); err == nil {
		return errors.New("exists")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	uid := uint32(900 + len(a.Users_))
	a.Users_[name] = spi.User{Name: name, UID: uid, GID: uid, Home: "/nonexistent", Shell: validate.NoLoginShell}
	a.Groups_[name] = &spi.Group{Name: name, GID: uid}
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
	a.Groups_[name] = &spi.Group{Name: name, GID: 2000 + uint32(len(a.Groups_))}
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

// InSudoGroup reports whether user is a member of the sudo group.
func (a *Accounts) InSudoGroup(user string) (bool, error) {
	gs, err := a.GroupsOf(user)
	if err != nil {
		return false, err
	}
	return slices.Contains(gs, "sudo"), nil
}

// HasSudoers reports whether an airctl sudoers drop-in exists for user.
func (a *Accounts) HasSudoers(user string) (bool, error) {
	_, ok, err := a.ReadSudoers(user)
	return ok, err
}

// SudoersPath returns the drop-in path.
func (a *Accounts) SudoersPath(name string) string { return "/etc/sudoers.d/airctl-" + name }

// ReadSudoers reads a drop-in (a test helper; airctl never reads it back).
func (a *Accounts) ReadSudoers(name string) ([]byte, bool, error) {
	b, _, err := a.FS.ReadFile(a.SudoersPath(name), 1<<16)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	return b, err == nil, err
}

// WriteSudoers writes a drop-in.
func (a *Accounts) WriteSudoers(ctx context.Context, name string, content []byte) error {
	a.sudoersMu.Lock()
	defer a.sudoersMu.Unlock()
	return a.FS.WriteFile(a.SudoersPath(name), content, 0o440, 0, 0)
}

// RemoveSudoers removes a drop-in.
func (a *Accounts) RemoveSudoers(name string) error {
	a.sudoersMu.Lock()
	defer a.sudoersMu.Unlock()
	return a.FS.Remove(a.SudoersPath(name))
}

// RemoveSudoersIf removes name only if it is still present and drop accepts
// the content read while sudoers mutations are excluded.
func (a *Accounts) RemoveSudoersIf(name string, drop func([]byte) bool) (bool, error) {
	a.sudoersMu.Lock()
	defer a.sudoersMu.Unlock()
	b, present, err := a.ReadSudoers(name)
	if err != nil || !present {
		return false, err
	}
	if drop == nil || !drop(b) {
		return false, nil
	}
	if a.BeforeSudoersUnlink != nil {
		a.BeforeSudoersUnlink(name)
	}
	if err := a.FS.Remove(a.SudoersPath(name)); err != nil {
		return false, err
	}
	return true, nil
}

// CaptureSudoers reads the drop-in with its mode and owner under sudoersMu.
func (a *Accounts) CaptureSudoers(name string) (spi.SudoersSnapshot, error) {
	a.sudoersMu.Lock()
	defer a.sudoersMu.Unlock()
	b, fi, err := a.FS.ReadFile(a.SudoersPath(name), 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return spi.SudoersSnapshot{}, nil
	}
	if err != nil {
		return spi.SudoersSnapshot{}, err
	}
	return spi.SudoersSnapshot{Present: true, Content: b, Mode: fi.Mode, UID: int(fi.UID), GID: int(fi.GID)}, nil
}

// RestoreSudoers puts a captured drop-in back exactly (content, mode, owner)
// or removes it when it was absent, under sudoersMu.
func (a *Accounts) RestoreSudoers(name string, snap spi.SudoersSnapshot) error {
	a.sudoersMu.Lock()
	defer a.sudoersMu.Unlock()
	if !snap.Present {
		return a.FS.Remove(a.SudoersPath(name))
	}
	return a.FS.WriteFile(a.SudoersPath(name), snap.Content, snap.Mode, snap.UID, snap.GID)
}

// ListJITSudoers lists JIT drop-in names ("jit-<user>").
func (a *Accounts) ListJITSudoers() ([]string, error) {
	prefix := "/etc/sudoers.d/airctl-jit-"
	var out []string
	if a.FS == nil {
		return nil, nil
	}
	for _, p := range a.FS.Paths() {
		if strings.HasPrefix(p, prefix) {
			out = append(out, "jit-"+strings.TrimPrefix(p, prefix))
		}
	}
	return out, nil
}
