// Package passwd implements spi.Accounts over /etc/passwd, /etc/group
// and the shadow-utils commands (argv only, via execx).
package passwd

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/execx"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/fsx"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// SudoersPrefix names airctl-managed drop-ins (/etc/sudoers.d/airctl-NAME).
const SudoersPrefix = "airctl-"

// maxSudoersDropIn bounds a captured drop-in.
const maxSudoersDropIn = 1 << 20

// System is the live account database.
type System struct {
	Etc       string // "/etc" (tests may point elsewhere for reads)
	sudoersMu sync.Mutex
}

var (
	_ spi.Accounts     = (*System)(nil)
	_ spi.SudoObserver = (*System)(nil)
)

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

func parseUser(f []string) (spi.User, bool) {
	if len(f) < 7 {
		return spi.User{}, false
	}
	uid, err1 := strconv.ParseUint(f[2], 10, 32)
	gid, err2 := strconv.ParseUint(f[3], 10, 32)
	if err1 != nil || err2 != nil {
		return spi.User{}, false
	}
	return spi.User{Name: f[0], UID: uint32(uid), GID: uint32(gid), Home: f[5], Shell: f[6]}, true
}

// Users lists all accounts.
func (s *System) Users() ([]spi.User, error) {
	rows, err := readLines(path.Join(s.etc(), "passwd"))
	if err != nil {
		return nil, err
	}
	var out []spi.User
	for _, r := range rows {
		if u, ok := parseUser(r); ok {
			out = append(out, u)
		}
	}
	return out, nil
}

// User looks up by name.
func (s *System) User(name string) (spi.User, error) {
	us, err := s.Users()
	if err != nil {
		return spi.User{}, err
	}
	for _, u := range us {
		if u.Name == name {
			return u, nil
		}
	}
	return spi.User{}, fmt.Errorf("user %s: %w", name, fault.NotFound)
}

// UserByUID looks up by uid.
func (s *System) UserByUID(uid uint32) (spi.User, error) {
	us, err := s.Users()
	if err != nil {
		return spi.User{}, err
	}
	for _, u := range us {
		if u.UID == uid {
			return u, nil
		}
	}
	return spi.User{}, fmt.Errorf("uid %d: %w", uid, fault.NotFound)
}

// Groups lists all groups.
func (s *System) Groups() ([]spi.Group, error) {
	rows, err := readLines(path.Join(s.etc(), "group"))
	if err != nil {
		return nil, err
	}
	var out []spi.Group
	for _, r := range rows {
		if len(r) < 4 {
			continue
		}
		gid, err := strconv.ParseUint(r[2], 10, 32)
		if err != nil {
			continue
		}
		g := spi.Group{Name: r[0], GID: uint32(gid)}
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
func (s *System) Group(name string) (spi.Group, error) {
	gs, err := s.Groups()
	if err != nil {
		return spi.Group{}, err
	}
	for _, g := range gs {
		if g.Name == name {
			return g, nil
		}
	}
	return spi.Group{}, fmt.Errorf("group %s: %w", name, fault.NotFound)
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
	return slices.Sorted(maps.Keys(set)), nil
}

// InSudoGroup reports whether user is a member of the sudo group.
func (s *System) InSudoGroup(user string) (bool, error) {
	gs, err := s.GroupsOf(user)
	if err != nil {
		return false, err
	}
	return slices.Contains(gs, validate.SudoGroup), nil
}

// HasSudoers reports whether the airctl sudoers drop-in of user exists.
func (s *System) HasSudoers(user string) (bool, error) {
	_, err := os.Stat(s.sudoersPath(user))
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, err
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
	if err := run(ctx, "/usr/sbin/useradd", "-m", "-s", validate.LoginShell, "--comment", "airctl managed user", "--", name); err != nil {
		return err
	}
	return run(ctx, "/usr/bin/passwd", "-l", name)
}

// CreateSystemUser implements spi.Accounts.
func (s *System) CreateSystemUser(ctx context.Context, name string) error {
	if err := validate.UserName(name, "user"); err != nil {
		return err
	}
	if err := run(ctx, "/usr/sbin/useradd", "--system", "--user-group", "--no-create-home", "--home-dir", SystemHome,
		"-s", validate.NoLoginShell, "--comment", "airctl service account", "--", name); err != nil {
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

// sudoersWitnessPrefix starts every undo witness. The leading dot makes
// sudo ignore the file.
const sudoersWitnessPrefix = ".airctl-undo-"

// sudoersTokenLen is the length of ids.IDs.Token (256 bits, hex).
const sudoersTokenLen = 64

func validSudoersName(name string) bool {
	if name == "" || strings.Contains(name, "..") {
		return false
	}
	for _, c := range name {
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func validSudoersToken(token string) bool {
	if len(token) != sudoersTokenLen {
		return false
	}
	for _, c := range token {
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return false
	}
	return true
}

func checkSudoersWitnessID(name, token string) error {
	if !validSudoersName(name) || !validSudoersToken(token) {
		return fault.New(fault.Invalid, "invalid sudoers witness id %q/%q", name, token)
	}
	return nil
}

func (s *System) sudoersDir() string {
	return path.Join(s.etc(), "sudoers.d")
}

func sudoersWitnessFile(name, token string) string {
	return sudoersWitnessPrefix + name + "-" + token
}

func (s *System) sudoersWitnessPath(name, token string) string {
	return path.Join(s.sudoersDir(), sudoersWitnessFile(name, token))
}

// ParseSudoersWitnessFile splits a witness file name into drop-in name and token.
func ParseSudoersWitnessFile(file string) (name, token string, ok bool) {
	rest, found := strings.CutPrefix(file, sudoersWitnessPrefix)
	if !found || len(rest) < sudoersTokenLen+2 {
		return "", "", false
	}
	token = rest[len(rest)-sudoersTokenLen:]
	if rest[len(rest)-sudoersTokenLen-1] != '-' {
		return "", "", false
	}
	name = rest[:len(rest)-sudoersTokenLen-1]
	if !validSudoersName(name) || !validSudoersToken(token) {
		return "", "", false
	}
	return name, token, true
}

// CaptureSudoers reads the drop-in with its mode and owner under sudoersMu.
func (s *System) CaptureSudoers(name string) (spi.SudoersSnapshot, error) {
	s.sudoersMu.Lock()
	defer s.sudoersMu.Unlock()
	return s.captureSudoersUnlocked(name)
}

// captureSudoersUnlocked reads the drop-in with its mode and owner. The
// caller must hold sudoersMu.
func (s *System) captureSudoersUnlocked(name string) (spi.SudoersSnapshot, error) {
	b, st, err := fsx.ReadFileAt(s.sudoersPath(name), maxSudoersDropIn)
	if fsx.IsNotExist(err) {
		return spi.SudoersSnapshot{}, nil
	}
	if err != nil {
		return spi.SudoersSnapshot{}, err
	}
	return spi.SudoersSnapshot{Present: true, Content: b, Mode: st.Mode & 0o7777, UID: int(st.Uid), GID: int(st.Gid)}, nil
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

// removeSudoersUnlocked removes the drop-in (missing is fine). Caller holds sudoersMu.
func (s *System) removeSudoersUnlocked(name string) error {
	err := fsx.RemoveAt(s.sudoersPath(name))
	if fsx.IsNotExist(err) {
		return nil
	}
	return err
}

func (s *System) witnessExistsUnlocked(name, token string) (bool, error) {
	if err := checkSudoersWitnessID(name, token); err != nil {
		return false, err
	}
	_, err := os.Lstat(s.sudoersWitnessPath(name, token))
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

func (s *System) removeWitnessUnlocked(name, token string) error {
	if err := checkSudoersWitnessID(name, token); err != nil {
		return err
	}
	err := fsx.RemoveAtSync(s.sudoersWitnessPath(name, token))
	if fsx.IsNotExist(err) {
		return nil
	}
	return err
}

// isolateSudoersUnlocked renames the live drop-in to token's witness and
// fsyncs the directory. Caller holds sudoersMu. The destination must not exist.
func (s *System) isolateSudoersUnlocked(name, token string) error {
	if err := checkSudoersWitnessID(name, token); err != nil {
		return err
	}
	d, err := fsx.OpenDir(s.sudoersDir())
	if err != nil {
		return err
	}
	defer d.Close()
	return d.RenameNoReplace(SudoersPrefix+name, sudoersWitnessFile(name, token))
}

func readSudoersNow(now spi.SudoersNow) (int64, error) {
	if now == nil {
		return 0, fault.New(fault.Internal, "sudoers clock is required")
	}
	return now()
}

// ReplaceSudoersIfMatch validates content and installs it atomically as
// root:root 0440 under sudoersMu only when the live drop-in still matches
// expected. If post-install visudo -cq fails, now is read under the lock
// and shouldRestoreBefore decides whether the prior snapshot is written back.
func (s *System) ReplaceSudoersIfMatch(ctx context.Context, name string, expected spi.SudoersExpect, content []byte, shouldRestoreBefore func(cur []byte, now int64) bool, now spi.SudoersNow) error {
	if now == nil {
		return fault.New(fault.Internal, "sudoers clock is required")
	}
	s.sudoersMu.Lock()
	defer s.sudoersMu.Unlock()
	cur, err := s.captureSudoersUnlocked(name)
	if err != nil {
		return err
	}
	if !sudoersMatches(cur, expected) {
		return fault.New(fault.Conflict, "sudoers %s changed before mutation", name)
	}
	if _, err := execx.Run(ctx, []string{"/usr/sbin/visudo", "-cq", "-f", "-"}, execx.Options{Stdin: content, Timeout: time.Minute}); err != nil {
		return fmt.Errorf("visudo rejected drop-in: %w", err)
	}
	if err := fsx.WriteFileAt(s.sudoersPath(name), content, 0o440, 0, 0); err != nil {
		return err
	}
	if _, err := execx.Run(ctx, []string{"/usr/sbin/visudo", "-cq"}, execx.Options{Timeout: time.Minute}); err != nil {
		n, nerr := readSudoersNow(now)
		if nerr != nil {
			rerr := s.removeSudoersUnlocked(name)
			return fmt.Errorf("visudo -c failed after install: %w", errors.Join(err, nerr, rerr))
		}
		if cur.Present && shouldRestoreBefore != nil && shouldRestoreBefore(cur.Content, n) {
			if rerr := fsx.WriteFileAt(s.sudoersPath(name), cur.Content, cur.Mode, cur.UID, cur.GID); rerr != nil {
				return fmt.Errorf("visudo -c failed after install: %w", errors.Join(err, fmt.Errorf("restore prior drop-in: %w", rerr)))
			}
			return fmt.Errorf("visudo -c failed after install (prior drop-in restored): %w", err)
		}
		if rerr := s.removeSudoersUnlocked(name); rerr != nil {
			return fmt.Errorf("visudo -c failed after install: %w", errors.Join(err, fmt.Errorf("remove bad drop-in: %w", rerr)))
		}
		return fmt.Errorf("visudo -c failed after install (drop-in removed): %w", err)
	}
	return nil
}

// ClearSudoersIfMatch isolates the drop-in into token's witness under
// sudoersMu only when the live drop-in still matches expected.
func (s *System) ClearSudoersIfMatch(name string, expected spi.SudoersExpect, token string) error {
	if err := checkSudoersWitnessID(name, token); err != nil {
		return err
	}
	s.sudoersMu.Lock()
	defer s.sudoersMu.Unlock()
	cur, err := s.captureSudoersUnlocked(name)
	if err != nil {
		return err
	}
	if !sudoersMatches(cur, expected) {
		return fault.New(fault.Conflict, "sudoers %s changed before clear", name)
	}
	if !cur.Present {
		return nil
	}
	return s.isolateSudoersUnlocked(name, token)
}

// renameWitnessToLiveUnlocked renames token's witness onto the live
// drop-in (replacing it) and fsyncs the directory. One POSIX rename both
// publishes the witness content as the live file and destroys the witness,
// so no crash can leave "before published, witness still present".
// Caller holds sudoersMu.
func (s *System) renameWitnessToLiveUnlocked(name, token string) error {
	if err := checkSudoersWitnessID(name, token); err != nil {
		return err
	}
	d, err := fsx.OpenDir(s.sudoersDir())
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Rename(sudoersWitnessFile(name, token), SudoersPrefix+name)
}

// publishBeforeViaWitnessUnlocked writes before into token's witness
// (atomic temp-file replace) and then renames the witness onto the live
// drop-in. Caller holds sudoersMu.
func (s *System) publishBeforeViaWitnessUnlocked(name, token string, before spi.SudoersSnapshot) error {
	if err := checkSudoersWitnessID(name, token); err != nil {
		return err
	}
	if err := fsx.WriteFileAt(s.sudoersWitnessPath(name, token), before.Content, before.Mode, before.UID, before.GID); err != nil {
		return err
	}
	return s.renameWitnessToLiveUnlocked(name, token)
}

// RevertSudoers undoes the step identified by token. See spi.Sudoers.
// Every path that publishes before does so either with no witness present
// (single atomic WriteFileAt of the live file) or by renaming this token's
// witness onto the live file, so before is never on disk while the witness
// that would authorize publishing it again still exists.
func (s *System) RevertSudoers(name, token string, before spi.SudoersSnapshot, shouldRestoreBefore func(before []byte, now int64) bool, afterPresent bool, afterSHA256 string, afterExpiresAt int64, now spi.SudoersNow) error {
	if err := checkSudoersWitnessID(name, token); err != nil {
		return err
	}
	if now == nil {
		return fault.New(fault.Internal, "sudoers clock is required")
	}
	s.sudoersMu.Lock()
	defer s.sudoersMu.Unlock()
	n, err := readSudoersNow(now)
	if err != nil {
		return err
	}
	cur, err := s.captureSudoersUnlocked(name)
	if err != nil {
		return err
	}
	witness, err := s.witnessExistsUnlocked(name, token)
	if err != nil {
		return err
	}
	restore := before.Present && shouldRestoreBefore != nil && shouldRestoreBefore(before.Content, n)
	if afterPresent {
		matched := cur.Present && sha256hex.Sum(cur.Content) == afterSHA256
		swept := !cur.Present && witness && afterExpiresAt > 0 && n >= afterExpiresAt
		switch {
		case matched && restore && witness:
			return s.publishBeforeViaWitnessUnlocked(name, token, before)
		case matched && restore:
			return fsx.WriteFileAt(s.sudoersPath(name), before.Content, before.Mode, before.UID, before.GID)
		case matched:
			if witness {
				if err := s.removeWitnessUnlocked(name, token); err != nil {
					return err
				}
			}
			return s.removeSudoersUnlocked(name)
		case swept && restore:
			return s.publishBeforeViaWitnessUnlocked(name, token, before)
		case witness:
			// swept && !restore, or neither matched nor swept.
			return s.removeWitnessUnlocked(name, token)
		}
		return nil
	}
	if !witness {
		return nil
	}
	if !cur.Present && restore {
		// The witness was renamed from the live drop-in by
		// ClearSudoersIfMatch and still holds before exactly.
		return s.renameWitnessToLiveUnlocked(name, token)
	}
	return s.removeWitnessUnlocked(name, token)
}

// ListJITSudoers lists airctl-managed JIT drop-in names ("jit-<user>").
func (s *System) ListJITSudoers() ([]string, error) {
	dir := s.sudoersDir()
	ents, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	prefix := SudoersPrefix + "jit-"
	var out []string
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, prefix) {
			out = append(out, strings.TrimPrefix(name, SudoersPrefix))
		}
	}
	return out, nil
}

// RemoveSudoersIf removes or isolates name only if it is still present and
// drop accepts the content read while sudoers mutations are excluded.
func (s *System) RemoveSudoersIf(name string, drop func([]byte) bool, witnessToken func([]byte) (string, bool, error)) (bool, error) {
	s.sudoersMu.Lock()
	defer s.sudoersMu.Unlock()
	b, err := os.ReadFile(s.sudoersPath(name))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if drop == nil || !drop(b) {
		return false, nil
	}
	if witnessToken != nil {
		token, keep, err := witnessToken(b)
		if err != nil {
			return false, err
		}
		if keep {
			if err := s.isolateSudoersUnlocked(name, token); err != nil {
				return false, err
			}
			return true, nil
		}
	}
	if err := fsx.RemoveAt(s.sudoersPath(name)); err != nil && !fsx.IsNotExist(err) {
		return false, err
	}
	return true, nil
}

// ListSudoersWitnesses lists isolated undo witnesses.
func (s *System) ListSudoersWitnesses() ([]spi.SudoersWitness, error) {
	ents, err := os.ReadDir(s.sudoersDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []spi.SudoersWitness
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		name, token, ok := ParseSudoersWitnessFile(e.Name())
		if !ok {
			continue
		}
		out = append(out, spi.SudoersWitness{Name: name, Token: token})
	}
	return out, nil
}

// RemoveSudoersWitness deletes one witness. Missing is success.
func (s *System) RemoveSudoersWitness(name, token string) error {
	if err := checkSudoersWitnessID(name, token); err != nil {
		return err
	}
	s.sudoersMu.Lock()
	defer s.sudoersMu.Unlock()
	return s.removeWitnessUnlocked(name, token)
}
