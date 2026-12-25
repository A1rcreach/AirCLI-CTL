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
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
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
	// BeforeSudoersRevertAttempt runs at the start of RevertSudoers, before
	// sudoersMu is taken. Tests use it to observe that a rollback has
	// entered the adapter while a sweep still holds the lock.
	BeforeSudoersRevertAttempt func(name string)
	// AfterSudoersCapture runs at the end of CaptureSudoers after sudoersMu
	// is released. Tests use it to interleave a sweep or concurrent write
	// between CaptureSudoers and ReplaceSudoersIfMatch/ClearSudoersIfMatch.
	AfterSudoersCapture func(name string)
	// ValidateSudoersPreInstall simulates pre-install visudo -cq -f -
	// validation failure before disk is touched.
	ValidateSudoersPreInstall func(name string, content []byte) error
	// ValidateSudoersPostInstall simulates post-install visudo -cq
	// validation failure while sudoersMu is still held.
	ValidateSudoersPostInstall func(name string, content []byte) error
	nextUID                    uint32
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

// SeedSudoers writes a drop-in directly for test fixture setup.
func (a *Accounts) SeedSudoers(name string, content []byte) error {
	a.sudoersMu.Lock()
	defer a.sudoersMu.Unlock()
	return a.FS.WriteFile(a.SudoersPath(name), content, 0o440, 0, 0)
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
	snap, err := a.captureSudoersUnlocked(name)
	a.sudoersMu.Unlock()
	if err != nil {
		return spi.SudoersSnapshot{}, err
	}
	if a.AfterSudoersCapture != nil {
		a.AfterSudoersCapture(name)
	}
	return snap, nil
}

func (a *Accounts) captureSudoersUnlocked(name string) (spi.SudoersSnapshot, error) {
	b, fi, err := a.FS.ReadFile(a.SudoersPath(name), 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return spi.SudoersSnapshot{}, nil
	}
	if err != nil {
		return spi.SudoersSnapshot{}, err
	}
	return spi.SudoersSnapshot{Present: true, Content: b, Mode: fi.Mode, UID: int(fi.UID), GID: int(fi.GID)}, nil
}

func sudoersMatches(cur spi.SudoersSnapshot, exp spi.SudoersExpect) bool {
	if cur.Present != exp.Present {
		return false
	}
	if !exp.Present {
		return true
	}
	return sha256hex.Sum(cur.Content) == exp.SHA256
}

// ReplaceSudoersIfMatch validates content and installs it atomically as
// root:root 0440 under sudoersMu only when the live drop-in still matches
// expected. Mirrors passwd.System.ReplaceSudoersIfMatch.
func (a *Accounts) ReplaceSudoersIfMatch(_ context.Context, name string, expected spi.SudoersExpect, restoreBeforeOnFail bool, content []byte) error {
	a.sudoersMu.Lock()
	defer a.sudoersMu.Unlock()
	cur, err := a.captureSudoersUnlocked(name)
	if err != nil {
		return err
	}
	if !sudoersMatches(cur, expected) {
		return fault.New(fault.Conflict, "sudoers %s changed before mutation", name)
	}
	if a.ValidateSudoersPreInstall != nil {
		if err := a.ValidateSudoersPreInstall(name, content); err != nil {
			return fmt.Errorf("visudo rejected drop-in: %w", err)
		}
	}
	if err := a.FS.WriteFile(a.SudoersPath(name), content, 0o440, 0, 0); err != nil {
		return err
	}
	if a.ValidateSudoersPostInstall != nil {
		if err := a.ValidateSudoersPostInstall(name, content); err != nil {
			if cur.Present && restoreBeforeOnFail {
				if rerr := a.FS.WriteFile(a.SudoersPath(name), cur.Content, cur.Mode, cur.UID, cur.GID); rerr != nil {
					return fmt.Errorf("visudo -c failed after install: %w", errors.Join(err, fmt.Errorf("restore prior drop-in: %w", rerr)))
				}
				return fmt.Errorf("visudo -c failed after install (prior drop-in restored): %w", err)
			}
			if rerr := a.FS.Remove(a.SudoersPath(name)); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
				return fmt.Errorf("visudo -c failed after install: %w", errors.Join(err, fmt.Errorf("remove bad drop-in: %w", rerr)))
			}
			return fmt.Errorf("visudo -c failed after install (drop-in removed): %w", err)
		}
	}
	return nil
}

// ClearSudoersIfMatch removes the drop-in under sudoersMu only when the live
// drop-in still matches expected.
func (a *Accounts) ClearSudoersIfMatch(name string, expected spi.SudoersExpect) error {
	a.sudoersMu.Lock()
	defer a.sudoersMu.Unlock()
	cur, err := a.captureSudoersUnlocked(name)
	if err != nil {
		return err
	}
	if !sudoersMatches(cur, expected) {
		return fault.New(fault.Conflict, "sudoers %s changed before clear", name)
	}
	if err := a.FS.Remove(a.SudoersPath(name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// RevertSudoers undoes a Replace/Clear when the live drop-in still matches
// the after-state, or when an expired after was already swept away.
func (a *Accounts) RevertSudoers(name string, before spi.SudoersSnapshot, restoreBefore bool, afterPresent bool, afterSHA256 string, afterExpiresAt int64, now int64) error {
	if a.BeforeSudoersRevertAttempt != nil {
		a.BeforeSudoersRevertAttempt(name)
	}
	a.sudoersMu.Lock()
	defer a.sudoersMu.Unlock()
	cur, err := a.captureSudoersUnlocked(name)
	if err != nil {
		return err
	}
	matched := (!afterPresent && !cur.Present) ||
		(afterPresent && cur.Present && sha256hex.Sum(cur.Content) == afterSHA256)
	sweptExpiredAfter := afterPresent && !cur.Present && afterExpiresAt > 0 && now >= afterExpiresAt
	if !matched && !sweptExpiredAfter {
		return nil
	}
	if !before.Present || !restoreBefore {
		err := a.FS.Remove(a.SudoersPath(name))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return a.FS.WriteFile(a.SudoersPath(name), before.Content, before.Mode, before.UID, before.GID)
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
