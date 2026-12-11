// Package accounts implements port.Accounts over /etc/passwd, /etc/group
// and the shadow-utils commands (argv only, via execx).
package passwd

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/execx"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/fsx"
)

// SudoersPrefix names airctl-managed drop-ins (/etc/sudoers.d/airctl-NAME).
const SudoersPrefix = "airctl-"

// System is the live account database.
type System struct {
	Etc string // "/etc" (tests may point elsewhere for reads)
}

var _ port.Accounts = (*System)(nil)

func (s *System) etc() string {
	if s.Etc == "" {
		return "/etc"
	}
	return s.Etc
}

func readLines(p string) ([][]string, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var out [][]string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		l := sc.Text()
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		out = append(out, strings.Split(l, ":"))
	}
	return out, sc.Err()
}

func parseUser(f []string) (account.User, bool) {
	if len(f) < 7 {
		return account.User{}, false
	}
	uid, err1 := strconv.ParseUint(f[2], 10, 32)
	gid, err2 := strconv.ParseUint(f[3], 10, 32)
	if err1 != nil || err2 != nil {
		return account.User{}, false
	}
	return account.User{Name: f[0], UID: uint32(uid), GID: uint32(gid), Home: f[5], Shell: f[6]}, true
}

// Users lists all accounts.
func (s *System) Users() ([]account.User, error) {
	rows, err := readLines(path.Join(s.etc(), "passwd"))
	if err != nil {
		return nil, err
	}
	var out []account.User
	for _, r := range rows {
		if u, ok := parseUser(r); ok {
			out = append(out, u)
		}
	}
	return out, nil
}

// User looks up by name.
func (s *System) User(name string) (account.User, error) {
	us, err := s.Users()
	if err != nil {
		return account.User{}, err
	}
	for _, u := range us {
		if u.Name == name {
			return u, nil
		}
	}
	return account.User{}, fmt.Errorf("user %s: %w", name, fault.NotFound)
}

// UserByUID looks up by uid.
func (s *System) UserByUID(uid uint32) (account.User, error) {
	us, err := s.Users()
	if err != nil {
		return account.User{}, err
	}
	for _, u := range us {
		if u.UID == uid {
			return u, nil
		}
	}
	return account.User{}, fmt.Errorf("uid %d: %w", uid, fault.NotFound)
}

// Groups lists all groups.
func (s *System) Groups() ([]account.Group, error) {
	rows, err := readLines(path.Join(s.etc(), "group"))
	if err != nil {
		return nil, err
	}
	var out []account.Group
	for _, r := range rows {
		if len(r) < 4 {
			continue
		}
		gid, err := strconv.ParseUint(r[2], 10, 32)
		if err != nil {
			continue
		}
		g := account.Group{Name: r[0], GID: uint32(gid)}
		for _, m := range strings.Split(r[3], ",") {
			if m != "" {
				g.Members = append(g.Members, m)
			}
		}
		out = append(out, g)
	}
	return out, nil
}

// Group looks up by name.
func (s *System) Group(name string) (account.Group, error) {
	gs, err := s.Groups()
	if err != nil {
		return account.Group{}, err
	}
	for _, g := range gs {
		if g.Name == name {
			return g, nil
		}
	}
	return account.Group{}, fmt.Errorf("group %s: %w", name, fault.NotFound)
}

// GroupsOf returns the primary and supplementary group names of user.
func (s *System) GroupsOf(user string) ([]string, error) {
	u, err := s.User(user)
	if err != nil {
		return nil, err
	}
	gs, err := s.Groups()
	if err != nil {
		return nil, err
	}
	set := map[string]bool{}
	for _, g := range gs {
		if g.GID == u.GID {
			set[g.Name] = true
		}
		for _, m := range g.Members {
			if m == user {
				set[g.Name] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for g := range set {
		out = append(out, g)
	}
	sort.Strings(out)
	return out, nil
}

func run(ctx context.Context, argv ...string) error {
	_, err := execx.Run(ctx, argv, execx.Options{Timeout: 2 * time.Minute})
	return err
}

// CreateUser creates a locked-password login user with a home directory.
func (s *System) CreateUser(ctx context.Context, name string) error {
	if err := validate.UserName(name, "user"); err != nil {
		return err
	}
	if err := run(ctx, "/usr/sbin/useradd", "-m", "-s", account.LoginShell, "--comment", "airctl managed user", "--", name); err != nil {
		return err
	}
	return run(ctx, "/usr/bin/passwd", "-l", name)
}

// CreateSystemUser implements port.Accounts.
func (s *System) CreateSystemUser(ctx context.Context, name string) error {
	if err := validate.UserName(name, "user"); err != nil {
		return err
	}
	if err := run(ctx, "/usr/sbin/useradd", "--system", "--user-group", "--no-create-home", "--home-dir", SystemHome,
		"-s", account.NoLoginShell, "--comment", "airctl service account", "--", name); err != nil {
		return err
	}
	return run(ctx, "/usr/bin/passwd", "-l", name)
}

// SystemHome is the (absent) home of service accounts.
const SystemHome = "/nonexistent"

// DeleteUser removes the user and its home (service accounts have none).
func (s *System) DeleteUser(ctx context.Context, name string) error {
	if u, err := s.User(name); err == nil && u.Home == SystemHome {
		return run(ctx, "/usr/sbin/userdel", "--", name)
	}
	return run(ctx, "/usr/sbin/userdel", "-r", "--", name)
}

// SetShell changes the login shell.
func (s *System) SetShell(ctx context.Context, name, shell string) error {
	return run(ctx, "/usr/sbin/usermod", "-s", shell, "--", name)
}

// CreateGroup creates a group.
func (s *System) CreateGroup(ctx context.Context, name string) error {
	return run(ctx, "/usr/sbin/groupadd", "--", name)
}

// DeleteGroup deletes a group.
func (s *System) DeleteGroup(ctx context.Context, name string) error {
	return run(ctx, "/usr/sbin/groupdel", "--", name)
}

// AddMember adds user to group.
func (s *System) AddMember(ctx context.Context, group, user string) error {
	return run(ctx, "/usr/bin/gpasswd", "-a", user, group)
}

// RemoveMember removes user from group.
func (s *System) RemoveMember(ctx context.Context, group, user string) error {
	return run(ctx, "/usr/bin/gpasswd", "-d", user, group)
}

// SudoersPath returns the drop-in path for name.
func (s *System) SudoersPath(name string) string { return s.sudoersPath(name) }

func (s *System) sudoersPath(name string) string {
	return path.Join(s.etc(), "sudoers.d", SudoersPrefix+name)
}

// ReadSudoers reads the airctl drop-in for name.
func (s *System) ReadSudoers(name string) ([]byte, bool, error) {
	b, _, err := fsx.ReadFileAt(s.sudoersPath(name), 64<<10)
	if fsx.IsNotExist(err) {
		return nil, false, nil
	}
	return b, err == nil, err
}

// WriteSudoers validates content with visudo (on a private temp file) and
// installs it atomically as root:root 0440.
func (s *System) WriteSudoers(ctx context.Context, name string, content []byte) error {
	if _, err := execx.Run(ctx, []string{"/usr/sbin/visudo", "-cq", "-f", "-"}, execx.Options{Stdin: content, Timeout: time.Minute}); err != nil {
		return fmt.Errorf("visudo rejected drop-in: %w", err)
	}
	if err := fsx.WriteFileAt(s.sudoersPath(name), content, 0o440, 0, 0); err != nil {
		return err
	}
	if _, err := execx.Run(ctx, []string{"/usr/sbin/visudo", "-cq"}, execx.Options{Timeout: time.Minute}); err != nil {
		_ = fsx.RemoveAt(s.sudoersPath(name))
		return fmt.Errorf("visudo -c failed after install (drop-in removed): %w", err)
	}
	return nil
}

// RemoveSudoers removes the drop-in (missing is fine).
func (s *System) RemoveSudoers(name string) error {
	err := fsx.RemoveAt(s.sudoersPath(name))
	if fsx.IsNotExist(err) {
		return nil
	}
	return err
}
