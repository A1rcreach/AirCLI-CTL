package plan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Hosts is the machine module of host accounts: host.user.ensure,
// host.user.remove, host.group.ensure, host.group.remove,
// host.group.member and host.sudoers.put. Every reversible step records
// its undo before touching host state; host.sudoers.put captures the prior
// snapshot under the sudoers lock, persists undo to the journal, then
// mutates via strict CAS under the sudoers lock so neither crashes nor
// concurrent sweeps can leave stale or resurrected privileges. Removing a
// user (with its home) or a group cannot be undone, so those intents are
// irreversible: a plan holds such a step alone, and recovery commits it
// when the account is already gone.
type Hosts struct {
	Directory spi.Directory
	Users     spi.UserAdmin
	Groups    spi.GroupAdmin
	Sudoers   spi.Sudoers
	Clock     clock.Clock
	IDs       ids.IDs
	// Journal lists unfinished operations so the expiry sweep can keep a
	// witness that an open sudoers step still needs for rollback.
	Journal  *journal.Journal
	OpsUser  string
	OpsGroup string
}

// Undo kinds of the host machine module.
const (
	undoHostUserDelete     = "plan.host.user-delete"     // payload: user name
	undoHostUserShell      = "plan.host.user-shell"      // payload: hostShell
	undoHostGroupDelete    = "plan.host.group-delete"    // payload: group name
	undoHostMemberRemove   = "plan.host.member-remove"   // payload: membership
	undoHostMemberAdd      = "plan.host.member-add"      // payload: membership
	undoHostSudoersRestore = "plan.host.sudoers-restore" // payload: sudoersRestore
)

// sudoersRestore is the undo of a host.sudoers.put step: the prior drop-in
// state plus the after-state fingerprint the step caused. Compensation is
// conditional — RevertSudoers only acts when the live content still matches
// AfterPresent/AfterSHA256, or when an expired after was already swept
// away (AfterExpiresAt) — and never reinstates an already-expired JIT.
type sudoersRestore struct {
	Name           string `json:"name"`
	Present        bool   `json:"present"`
	Backup         string `json:"backup,omitempty"`
	SHA256         string `json:"sha256,omitempty"`
	Mode           uint32 `json:"mode,omitempty"`
	UID            int    `json:"uid,omitempty"`
	GID            int    `json:"gid,omitempty"`
	AfterPresent   bool   `json:"after_present"`
	AfterSHA256    string `json:"after_sha256,omitempty"`
	AfterExpiresAt int64  `json:"after_expires_at,omitempty"`
	Token          string `json:"token"`
}

// sudoersUndoStep stores the prior snapshot (and after fingerprint) as a
// journal undo step. before.Content must still be available when Present.
func (h *Hosts) sudoersUndoStep(op *journal.Op, dropIn string, before spi.SudoersSnapshot, afterPresent bool, after []byte, token string) (journal.Step, error) {
	r := h.sudoersRestoreFrom(before, dropIn, afterPresent, after)
	r.Token = token
	if before.Present {
		b, err := op.SaveBackup(dropIn, before.Content)
		if err != nil {
			return journal.Step{}, err
		}
		r.Backup, r.SHA256 = b, sha256hex.Sum(before.Content)
	}
	return journal.NewStep(undoHostSudoersRestore, r), nil
}

// revertSudoers applies the conditional compensation for one undo payload.
func (h *Hosts) revertSudoers(r sudoersRestore, beforeContent []byte) error {
	if _, err := h.nowUnix(); err != nil {
		return err
	}
	snap := spi.SudoersSnapshot{Present: r.Present, Content: beforeContent, Mode: r.Mode, UID: r.UID, GID: r.GID}
	return h.Sudoers.RevertSudoers(r.Name, r.Token, snap, func(before []byte, now int64) bool {
		return r.Present && !jitSudoersExpired(before, now)
	}, r.AfterPresent, r.AfterSHA256, r.AfterExpiresAt, h.nowUnix)
}

// jitSudoersExpired reports whether content is a JIT drop-in whose deadline
// has already passed at now. Permanent drop-ins (no expiry header) are never
// expired.
func jitSudoersExpired(content []byte, now int64) bool {
	exp, ok := ParseJITSudoersExpiry(content)
	return ok && now >= exp
}

type membership struct {
	Group string `json:"group"`
	User  string `json:"user"`
}

type hostShell struct {
	User  string `json:"user"`
	Shell string `json:"shell"`
}

// Intents names the intents the module performs.
func (h *Hosts) Intents() []api.Intent {
	return []api.Intent{api.IntentHostUserEnsure, api.IntentHostUserRemove, api.IntentHostGroupEnsure, api.IntentHostGroupRemove,
		api.IntentHostGroupMember, api.IntentHostSudoersPut}
}

// Irreversible: removing an account or a group cannot be undone.
func (h *Hosts) Irreversible(s api.Step) bool {
	return s.Intent == api.IntentHostUserRemove || s.Intent == api.IntentHostGroupRemove
}

// Done reports whether an irreversible step already took effect.
func (h *Hosts) Done(_ context.Context, s api.Step) (bool, error) {
	var err error
	if s.Intent == api.IntentHostUserRemove {
		_, err = h.Directory.User(s.Target)
	} else {
		_, err = h.Directory.Group(s.Target)
	}
	if errors.Is(err, fault.NotFound) {
		return true, nil
	}
	return false, err
}

// Check is the safety floor of a host step (names only; the live account
// is checked when the step runs).
func (h *Hosts) Check(s api.Step) error {
	if s.Expect != "" {
		return fault.User(fault.Invalid, "err.detail.plan.host_step_no_expect", nil, "a host step carries no expect")
	}
	switch s.Intent {
	case api.IntentHostUserEnsure:
		var p api.HostUser
		if err := decodeStrict(s.Payload, &p); err != nil {
			return fault.User(fault.Invalid, "err.detail.plan.payload", nil, "host.user.ensure: %v", err)
		}
		if !validate.UserKind(p.Kind) {
			return fault.User(fault.Invalid, "err.detail.plan.host_user_kind", map[string]string{"kind": p.Kind}, "host.user.ensure: unknown kind %q", p.Kind)
		}
		if p.Shell != "" && p.Shell != validate.LoginShell && p.Shell != validate.NoLoginShell {
			return fault.User(fault.Invalid, "err.detail.plan.host_user_shell", map[string]string{"shell": p.Shell}, "host.user.ensure: shell %q is not one AirCreach sets", p.Shell)
		}
		if p.Kind == validate.KindSystem && p.Shell == validate.LoginShell {
			return fault.User(fault.Invalid, "err.detail.plan.host_user_service_login", nil, "host.user.ensure: a service account never logs in")
		}
		return machine.CheckHostUserName(s.Target, h.OpsUser)
	case api.IntentHostUserRemove:
		if len(s.Payload) > 0 {
			return fault.User(fault.Invalid, "err.detail.plan.intent_no_payload", map[string]string{"intent": string(s.Intent)}, "host.user.remove carries no payload")
		}
		return machine.CheckHostUserName(s.Target, h.OpsUser)
	case api.IntentHostGroupEnsure, api.IntentHostGroupRemove:
		if len(s.Payload) > 0 {
			return fault.User(fault.Invalid, "err.detail.plan.intent_no_payload", map[string]string{"intent": string(s.Intent)}, "%s carries no payload", s.Intent)
		}
		return machine.CheckHostGroupName(s.Target, h.OpsGroup)
	case api.IntentHostGroupMember:
		var p api.HostMember
		if err := decodeStrict(s.Payload, &p); err != nil {
			return fault.User(fault.Invalid, "err.detail.plan.payload", nil, "host.group.member: %v", err)
		}
		if err := validate.UserName(p.User, "user"); err != nil {
			return err
		}
		if validate.ReservedUsers[p.User] {
			return fault.User(fault.SafetyCheck, "err.detail.host.user_is_reserved", map[string]string{"user": fmt.Sprint(p.User)}, "user %s is reserved", p.User)
		}
		return machine.CheckMemberGroup(s.Target, h.OpsGroup)
	default:
		var p api.HostSudoers
		if err := decodeStrict(s.Payload, &p); err != nil {
			return fault.User(fault.Invalid, "err.detail.plan.payload", nil, "host.sudoers.put: %v", err)
		}
		if _, err := sudoersDropIn(s.Target, p.Slot); err != nil {
			return err
		}
		if p.Slot == "jit" && p.Present && p.ExpiresAt <= 0 {
			return fault.User(fault.Invalid, "err.detail.plan.payload", nil, "host.sudoers.put: jit slot requires positive expires_at")
		}
		return machine.CheckHostUserName(s.Target, h.OpsUser)
	}
}

// Run records the undo, then acts.
func (h *Hosts) Run(ctx context.Context, op *journal.Op, s api.Step) ([]machine.Owned, error) {
	switch s.Intent {
	case api.IntentHostUserEnsure:
		var p api.HostUser
		if err := decodeStrict(s.Payload, &p); err != nil {
			return nil, err
		}
		return nil, h.ensureUser(ctx, op, s.Target, p)
	case api.IntentHostUserRemove:
		return nil, h.removeUser(ctx, s.Target)
	case api.IntentHostGroupEnsure:
		return nil, h.ensureGroup(ctx, op, s.Target)
	case api.IntentHostGroupRemove:
		return nil, h.removeGroup(ctx, s.Target)
	case api.IntentHostGroupMember:
		var p api.HostMember
		if err := decodeStrict(s.Payload, &p); err != nil {
			return nil, err
		}
		return nil, h.member(ctx, op, s.Target, p)
	default:
		var p api.HostSudoers
		if err := decodeStrict(s.Payload, &p); err != nil {
			return nil, err
		}
		return nil, h.sudoers(ctx, op, s.Target, p.Slot, p.Present, p.ExpiresAt)
	}
}

func (h *Hosts) ensureUser(ctx context.Context, op *journal.Op, name string, p api.HostUser) error {
	u, err := h.Directory.User(name)
	switch {
	case errors.Is(err, fault.NotFound):
		if _, err := h.Directory.Group(name); err == nil {
			return fault.User(fault.Conflict, "err.detail.node.exists", map[string]string{"kind": "group", "name": fmt.Sprint(name)}, "a group named %s already exists", name)
		}
		if err := op.Undo(ctx, journal.NewStep(undoHostUserDelete, name)); err != nil {
			return err
		}
		create := h.Users.CreateUser
		if p.Kind == validate.KindSystem {
			create = h.Users.CreateSystemUser
		}
		if err := create(ctx, name); err != nil {
			return err
		}
		if u, err = h.Directory.User(name); err != nil {
			return err
		}
		groups, err := h.Directory.GroupsOf(name)
		if err != nil {
			return err
		}
		if err := machine.CheckCreatedUser(account.User(u), p.Kind, groups); err != nil {
			return err
		}
	case err != nil:
		return err
	}
	if p.Shell == "" || u.Shell == p.Shell {
		return nil
	}
	if !machine.LoginUser(account.User(u)) {
		return fault.User(fault.SafetyCheck, "err.detail.plan.user_uid_login_account", map[string]string{"user": fmt.Sprint(name), "uid": fmt.Sprint(u.UID)}, "user %s (uid %d) is not a login account", name, u.UID)
	}
	if err := op.Undo(ctx, journal.NewStep(undoHostUserShell, hostShell{name, u.Shell})); err != nil {
		return err
	}
	return h.Users.SetShell(ctx, name, p.Shell)
}

func (h *Hosts) removeUser(ctx context.Context, name string) error {
	u, err := h.Directory.User(name)
	if errors.Is(err, fault.NotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	primary, _ := h.Directory.Group(name)
	if err := machine.RemovableUser(account.User(u), account.Group(primary)); err != nil {
		return err
	}
	if h.isMember(validate.SudoGroup, name) {
		return fault.User(fault.Conflict, "err.detail.identity.user_has_sudo_revoke_it_first", map[string]string{"user": fmt.Sprint(name)}, "user %s has sudo; revoke it first", name)
	}
	if err := h.Users.DeleteUser(ctx, name); err != nil {
		return err
	}
	if _, err := h.Directory.User(name); err == nil {
		return fault.User(fault.ServiceFailed, "err.detail.plan.user_still_exists", map[string]string{"name": name}, "user %s still exists after userdel", name)
	}
	return nil
}

func (h *Hosts) ensureGroup(ctx context.Context, op *journal.Op, name string) error {
	if _, err := h.Directory.Group(name); err == nil {
		return nil
	} else if !errors.Is(err, fault.NotFound) {
		return err
	}
	if err := op.Undo(ctx, journal.NewStep(undoHostGroupDelete, name)); err != nil {
		return err
	}
	return h.Groups.CreateGroup(ctx, name)
}

func (h *Hosts) removeGroup(ctx context.Context, name string) error {
	g, err := h.Directory.Group(name)
	if errors.Is(err, fault.NotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if !validate.LoginUID(g.GID) {
		return fault.User(fault.SafetyCheck, "err.detail.plan.group_gid_is_a_system_group", map[string]string{"group": fmt.Sprint(name), "gid": fmt.Sprint(g.GID)}, "group %s (gid %d) is a system group", name, g.GID)
	}
	users, err := h.Directory.Users()
	if err != nil {
		return err
	}
	for _, u := range users {
		if u.GID == g.GID {
			return fault.User(fault.Conflict, "err.detail.identity.group_is_the_primary_group_of", map[string]string{"group": fmt.Sprint(name), "value": fmt.Sprint(u.Name)}, "group %s is the primary group of %s", name, u.Name)
		}
	}
	return h.Groups.DeleteGroup(ctx, name)
}

func (h *Hosts) member(ctx context.Context, op *journal.Op, group string, p api.HostMember) error {
	u, err := h.Directory.User(p.User)
	if err != nil {
		return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "user", "name": fmt.Sprint(p.User)}, "user %s does not exist", p.User)
	}
	if !machine.LoginUser(account.User(u)) && !(p.User == h.OpsUser && group != validate.SudoGroup) {
		return fault.User(fault.SafetyCheck, "err.detail.plan.user_uid_login_account", map[string]string{"user": fmt.Sprint(p.User), "uid": fmt.Sprint(u.UID)}, "user %s (uid %d) is not a login account", p.User, u.UID)
	}
	if group == validate.SudoGroup && p.Present && !validate.LoginShellPath(u.Shell) {
		return fault.User(fault.SafetyCheck, "err.detail.plan.user_cannot_log_in_no_sudo", map[string]string{"user": fmt.Sprint(p.User)}, "user %s cannot log in; no sudo", p.User)
	}
	if h.isMember(group, p.User) == p.Present {
		return nil
	}
	ms := membership{group, p.User}
	if p.Present {
		if err := op.Undo(ctx, journal.NewStep(undoHostMemberRemove, ms)); err != nil {
			return err
		}
		return h.Groups.AddMember(ctx, group, p.User)
	}
	if err := op.Undo(ctx, journal.NewStep(undoHostMemberAdd, ms)); err != nil {
		return err
	}
	return h.Groups.RemoveMember(ctx, group, p.User)
}

func sudoersDropIn(user, slot string) (string, error) {
	switch slot {
	case "":
		return user, nil
	case "jit":
		return "jit-" + user, nil
	default:
		return "", fault.User(fault.Invalid, "err.detail.plan.payload", nil, "host.sudoers.put: unsupported slot %q", slot)
	}
}

// JITSudoersExpiryPrefix is the metadata comment header written into temporary
// JIT sudoers drop-ins. The host-agent SweepExpiredJIT reads it to reclaim
// drop-ins after their deadline even when the control plane is down.
const JITSudoersExpiryPrefix = "# airctl-jit-expires-at: "

// ParseJITSudoersExpiry extracts the unix expiry timestamp from a JIT sudoers
// drop-in's metadata header. Used by SweepExpiredJIT on the host agent.
func ParseJITSudoersExpiry(content []byte) (int64, bool) {
	for line := range strings.SplitSeq(string(content), "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), JITSudoersExpiryPrefix)
		if !ok {
			continue
		}
		rest = strings.TrimSpace(rest)
		if !decimalDigits(rest) {
			continue
		}
		ts, err := strconv.ParseInt(rest, 10, 64)
		if err == nil && ts > 0 {
			return ts, true
		}
	}
	return 0, false
}

// decimalDigits reports whether s is a non-empty run of ASCII digits, so
// signs, base prefixes and trailing garbage are rejected.
func decimalDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// SudoersOpPrefix marks the operation token written at the top of a
// drop-in installed by host.sudoers.put.
const SudoersOpPrefix = "# airctl-op: "

// ParseSudoersOpToken extracts the operation token comment. It scans every
// line, so it is independent of the order of the expiry header.
func ParseSudoersOpToken(content []byte) (string, bool) {
	for line := range strings.SplitSeq(string(content), "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), SudoersOpPrefix)
		if !ok {
			continue
		}
		tok := strings.TrimSpace(rest)
		if validSudoersToken(tok) {
			return tok, true
		}
	}
	return "", false
}

func validSudoersToken(token string) bool {
	if len(token) != 64 {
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

func (h *Hosts) unfinishedSudoersTokens(ctx context.Context) (map[string]struct{}, error) {
	if h.Journal == nil {
		return nil, fmt.Errorf("jit sudoers sweep: journal unavailable")
	}
	steps, err := h.Journal.UnfinishedUndo(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]struct{}{}
	for _, step := range steps {
		if step.Kind != undoHostSudoersRestore {
			continue
		}
		var r sudoersRestore
		if err := json.Unmarshal(step.Payload, &r); err != nil {
			return nil, fmt.Errorf("jit sudoers sweep: decode undo: %w", err)
		}
		if r.Token != "" {
			out[r.Token] = struct{}{}
		}
	}
	return out, nil
}

func (h *Hosts) SweepExpiredJIT(ctx context.Context, now int64) (int, error) {
	if h == nil || h.Sudoers == nil {
		return 0, fmt.Errorf("jit sudoers sweep: sudoers store unavailable")
	}
	names, err := h.Sudoers.ListJITSudoers()
	if err != nil {
		return 0, err
	}
	var unfinished map[string]struct{}
	var unfinishedErr error
	unfinishedLoaded := false
	load := func() (map[string]struct{}, error) {
		if !unfinishedLoaded {
			unfinished, unfinishedErr = h.unfinishedSudoersTokens(ctx)
			unfinishedLoaded = true
		}
		return unfinished, unfinishedErr
	}
	removed := 0
	var errs []error
	for _, name := range names {
		if ctx.Err() != nil {
			return removed, ctx.Err()
		}
		ok, err := h.Sudoers.RemoveSudoersIf(name, func(content []byte) bool {
			exp, parsed := ParseJITSudoersExpiry(content)
			return parsed && now >= exp
		}, func(content []byte) (string, bool, error) {
			tok, parsed := ParseSudoersOpToken(content)
			if !parsed {
				return "", false, nil
			}
			set, err := load()
			if err != nil {
				return "", false, err
			}
			_, keep := set[tok]
			return tok, keep, nil
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("remove %s: %w", name, err))
			continue
		}
		if ok {
			removed++
		}
	}
	if err := h.pruneSudoersWitnesses(ctx, load); err != nil {
		errs = append(errs, err)
	}
	return removed, errors.Join(errs...)
}

func (h *Hosts) pruneSudoersWitnesses(ctx context.Context, load func() (map[string]struct{}, error)) error {
	witnesses, err := h.Sudoers.ListSudoersWitnesses()
	if err != nil {
		return err
	}
	if len(witnesses) == 0 {
		return nil
	}
	set, err := load()
	if err != nil {
		return err
	}
	var errs []error
	for _, w := range witnesses {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if _, keep := set[w.Token]; keep {
			continue
		}
		if err := h.Sudoers.RemoveSudoersWitness(w.Name, w.Token); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (h *Hosts) sudoers(ctx context.Context, op *journal.Op, name, slot string, present bool, expiresAt int64) error {
	if _, err := h.nowUnix(); err != nil {
		return err
	}
	dropIn, err := sudoersDropIn(name, slot)
	if err != nil {
		return err
	}
	if present && slot == "jit" && expiresAt <= 0 {
		return fault.User(fault.Invalid, "err.detail.plan.payload", nil, "host.sudoers.put: jit slot requires positive expires_at")
	}
	if present {
		u, err := h.Directory.User(name)
		if err != nil {
			return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "user", "name": fmt.Sprint(name)}, "user %s does not exist", name)
		}
		if !machine.LoginUser(account.User(u)) || !validate.LoginShellPath(u.Shell) {
			return fault.User(fault.SafetyCheck, "err.detail.plan.user_login_account_sudo", map[string]string{"user": fmt.Sprint(name)}, "user %s is not a login account; no sudo", name)
		}
	}
	before, err := h.Sudoers.CaptureSudoers(dropIn)
	if err != nil {
		return err
	}
	if h.IDs == nil {
		return fault.New(fault.Internal, "plan.Hosts: ids is required")
	}
	token := h.IDs.Token()
	if !validSudoersToken(token) {
		return fault.New(fault.Internal, "plan.Hosts: sudoers token is invalid")
	}
	var after []byte
	if present {
		content := SudoersOpPrefix + token + "\n" + name + " ALL=(ALL) NOPASSWD:ALL\n"
		if slot == "jit" {
			content = SudoersOpPrefix + token + "\n" + fmt.Sprintf("%s%d\n", JITSudoersExpiryPrefix, expiresAt) + name + " ALL=(ALL) NOPASSWD:ALL\n"
		}
		after = []byte(content)
	}
	// Persist undo BEFORE touching disk so a crash after the CAS mutation
	// still has its journal record for recovery.
	restore, err := h.sudoersUndoStep(op, dropIn, before, present, after, token)
	if err != nil {
		return err
	}
	if err := op.Undo(ctx, restore); err != nil {
		return err
	}
	expected := spi.SudoersExpect{Present: before.Present}
	if before.Present {
		expected.SHA256 = sha256hex.Sum(before.Content)
	}
	if present {
		return h.Sudoers.ReplaceSudoersIfMatch(ctx, dropIn, expected, after, func(cur []byte, now int64) bool {
			return before.Present && !jitSudoersExpired(cur, now)
		}, h.nowUnix)
	}
	return h.Sudoers.ClearSudoersIfMatch(dropIn, expected, token)
}

func (h *Hosts) sudoersRestoreFrom(before spi.SudoersSnapshot, dropIn string, afterPresent bool, after []byte) sudoersRestore {
	r := sudoersRestore{
		Name: dropIn, Present: before.Present, Mode: before.Mode, UID: before.UID, GID: before.GID,
		AfterPresent: afterPresent,
	}
	if afterPresent {
		r.AfterSHA256 = sha256hex.Sum(after)
		if exp, ok := ParseJITSudoersExpiry(after); ok {
			r.AfterExpiresAt = exp
		}
	}
	return r
}

func (h *Hosts) nowUnix() (int64, error) {
	if h == nil || h.Clock == nil {
		return 0, fault.New(fault.Internal, "plan.Hosts: clock is required")
	}
	return h.Clock.Now().Unix(), nil
}

func (h *Hosts) isMember(group, user string) bool {
	g, err := h.Directory.Group(group)
	return err == nil && slices.Contains(g.Members, user)
}

// RegisterCompensators registers the host undo kinds. Each checks the
// live state first, so running it twice is harmless.
func (h *Hosts) RegisterCompensators(j *journal.Journal) {
	journal.Finalize(j, undoHostSudoersRestore, func(_ context.Context, r sudoersRestore) error {
		if r.Token == "" {
			return nil
		}
		return h.Sudoers.RemoveSudoersWitness(r.Name, r.Token)
	})
	journal.Compensate(j, undoHostSudoersRestore, func(_ context.Context, r sudoersRestore) error {
		var content []byte
		if r.Present {
			data, err := j.ReadBackup(r.Backup, r.SHA256)
			if err != nil {
				return err
			}
			content = data
		}
		return h.revertSudoers(r, content)
	})
	journal.Compensate(j, undoHostUserDelete, func(ctx context.Context, name string) error {
		if _, err := h.Directory.User(name); errors.Is(err, fault.NotFound) {
			return nil
		}
		return h.Users.DeleteUser(ctx, name)
	})
	journal.Compensate(j, undoHostUserShell, func(ctx context.Context, u hostShell) error {
		return h.Users.SetShell(ctx, u.User, u.Shell)
	})
	journal.Compensate(j, undoHostGroupDelete, func(ctx context.Context, name string) error {
		if _, err := h.Directory.Group(name); errors.Is(err, fault.NotFound) {
			return nil
		}
		return h.Groups.DeleteGroup(ctx, name)
	})
	journal.Compensate(j, undoHostMemberRemove, func(ctx context.Context, ms membership) error {
		if !h.isMember(ms.Group, ms.User) {
			return nil
		}
		return h.Groups.RemoveMember(ctx, ms.Group, ms.User)
	})
	journal.Compensate(j, undoHostMemberAdd, func(ctx context.Context, ms membership) error {
		if h.isMember(ms.Group, ms.User) {
			return nil
		}
		return h.Groups.AddMember(ctx, ms.Group, ms.User)
	})
}
