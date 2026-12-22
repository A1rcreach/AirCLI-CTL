package plan

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/authkeys"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Keys is the machine module of users' SSH keys: ssh.keys.apply (a
// declared change of a user's authorized_keys), ssh.keys.generate (a key
// pair whose private half stays in root's generated keys directory (.airctl/secrets/keys), its
// public half added for the user) and ssh.keys.cleanup (deleting a user's
// generated private keys; irreversible). authorized_keys is read and
// written with the user's identity; its old content is the undo.
type Keys struct {
	Directory spi.Directory
	Dropped   spi.Dropped
	Files     spi.Files
	KeyGen    spi.KeyGen
	Layout    layout.Layout
	OpsUser   string
}

const undoKeysRestore = "plan.ssh.keys-restore"

// keysBackup restores a user's authorized_keys (Backup=="" → empty file),
// written with the user's identity.
type keysBackup struct {
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
	Home   string `json:"home"`
	Backup string `json:"backup,omitempty"`
}

// Intents names the intents the module performs.
func (k *Keys) Intents() []api.Intent {
	return []api.Intent{api.IntentSSHKeysApply, api.IntentSSHKeysGenerate, api.IntentSSHKeysCleanup}
}

// Irreversible: deleted private keys cannot be brought back.
func (k *Keys) Irreversible(s api.Step) bool { return s.Intent == api.IntentSSHKeysCleanup }

// Done reports whether a cleanup already took effect.
func (k *Keys) Done(_ context.Context, s api.Step) (bool, error) {
	ok, err := k.Files.Exists(path.Join(k.Layout.Keys(), s.Target))
	return err == nil && !ok, err
}

// Check is the safety floor of a key step (the user is checked when the
// step runs).
func (k *Keys) Check(s api.Step) error {
	if err := validate.UserName(s.Target, "user"); err != nil {
		return err
	}
	if validate.ReservedUsers[s.Target] {
		return fault.User(fault.SafetyCheck, "err.detail.host.keys_managed_aircreach", map[string]string{"value": fmt.Sprint(s.Target)}, "keys of %s are not managed by AirCreach", s.Target)
	}
	switch s.Intent {
	case api.IntentSSHKeysApply:
		var p api.SSHKeysDelta
		if err := decodeStrict(s.Payload, &p); err != nil {
			return fault.User(fault.Invalid, "err.detail.plan.payload", nil, "ssh.keys.apply: %v", err)
		}
		for _, l := range p.Add {
			if _, err := authkeys.ParseSingle(l); err != nil {
				return err
			}
		}
		for _, fp := range append(append(append([]string{}, p.Enable...), p.Disable...), p.Remove...) {
			if err := validate.Fingerprint(fp); err != nil {
				return err
			}
		}
	case api.IntentSSHKeysGenerate:
		var p api.SSHKeysGenerate
		if err := decodeStrict(s.Payload, &p); err != nil {
			return fault.User(fault.Invalid, "err.detail.plan.payload", nil, "ssh.keys.generate: %v", err)
		}
		if err := validate.Label(p.File, "file"); err != nil || strings.ContainsAny(p.File, "/ ") || strings.HasPrefix(p.File, ".") {
			return fault.User(fault.Invalid, "err.detail.plan.ssh_key_file", map[string]string{"file": p.File}, "ssh.keys.generate: %q is not a key file name", p.File)
		}
		if user, label, ok := strings.Cut(p.Comment, "@airctl-"); !ok || user != s.Target || validate.Label(label, "name") != nil {
			return fault.User(fault.Invalid, "err.detail.plan.ssh_key_comment", map[string]string{"comment": p.Comment, "user": s.Target}, "ssh.keys.generate: comment %q is not %s@airctl-<name>", p.Comment, s.Target)
		}
	default:
		if len(s.Payload) > 0 || s.Expect != "" {
			return fault.User(fault.Invalid, "err.detail.plan.ssh_cleanup_payload", nil, "ssh.keys.cleanup carries no payload and no expect")
		}
	}
	return nil
}

// user resolves a user whose keys airctl may manage.
func (k *Keys) user(name string) (spi.User, error) {
	u, err := k.Directory.User(name)
	if err != nil {
		return u, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "user", "name": fmt.Sprint(name)}, "user %s does not exist", name)
	}
	if u.UID == 0 || (!validate.LoginUID(u.UID) && name != k.OpsUser) {
		return u, fault.User(fault.SafetyCheck, "err.detail.host.keys_system_account_managed_aircreach", map[string]string{"account": fmt.Sprint(name)}, "keys of system account %s are not managed by AirCreach", name)
	}
	if u.Home == "" || !strings.HasPrefix(u.Home, "/") {
		return u, fault.User(fault.SafetyCheck, "err.detail.host.user_has_no_absolute_home_directory", map[string]string{"user": fmt.Sprint(name)}, "user %s has no absolute home directory", name)
	}
	return u, nil
}

// Run records the undo, then acts.
func (k *Keys) Run(ctx context.Context, op *journal.Op, s api.Step) ([]machine.Owned, error) {
	if s.Intent == api.IntentSSHKeysCleanup {
		return nil, k.Files.RemoveTree(path.Join(k.Layout.Keys(), s.Target))
	}
	u, err := k.user(s.Target)
	if err != nil {
		return nil, err
	}
	var p api.SSHKeysDelta
	if s.Intent == api.IntentSSHKeysGenerate {
		var g api.SSHKeysGenerate
		if err := decodeStrict(s.Payload, &g); err != nil {
			return nil, err
		}
		line, err := k.generate(ctx, op, u.Name, g)
		if err != nil {
			return nil, err
		}
		p.Add = []string{line}
	} else if err := decodeStrict(s.Payload, &p); err != nil {
		return nil, err
	}
	return nil, k.apply(ctx, op, u, s.Expect, p)
}

func (k *Keys) generate(ctx context.Context, op *journal.Op, user string, g api.SSHKeysGenerate) (string, error) {
	dir := path.Join(k.Layout.Keys(), user)
	for _, d := range []string{k.Layout.Keys(), dir} {
		if err := k.Files.EnsureDir(d, layout.PrivateDirMode, 0, 0); err != nil {
			return "", err
		}
	}
	priv := path.Join(dir, g.File)
	if ok, err := k.Files.Exists(priv); err != nil || ok {
		return "", errors.Join(err, fault.User(fault.Conflict, "err.detail.node.exists", map[string]string{"kind": "key", "name": fmt.Sprint(priv)}, "a key %s already exists", priv))
	}
	if err := op.Undo(ctx, journal.RemoveFile(priv), journal.RemoveFile(priv+".pub")); err != nil {
		return "", err
	}
	pub, err := k.KeyGen.Generate(ctx, priv, g.Comment)
	if err != nil {
		return "", err
	}
	key, err := authkeys.ParseSingle(pub)
	if err != nil {
		return "", err
	}
	return key.Line(), nil
}

// apply changes u's authorized_keys by exactly p, if it still has the
// content the control service read (expect).
func (k *Keys) apply(ctx context.Context, op *journal.Op, u spi.User, expect string, p api.SSHKeysDelta) error {
	cred := spi.Cred{UID: u.UID, GID: u.GID}
	content, _, err := k.Dropped.ReadKeys(ctx, cred, u.Home)
	if err != nil {
		return err
	}
	if authkeys.Digest(content) != expect {
		return fault.User(fault.Conflict, "err.detail.plan.authorized_keys_changed_since_read", map[string]string{"value": fmt.Sprint(u.Name)}, "authorized_keys of %s changed since it was read", u.Name)
	}
	before := authkeys.ParseFile(content)
	after := authkeys.ParseFile(content)
	var add []string
	for _, l := range p.Add {
		key, err := authkeys.ParseSingle(l)
		if err != nil {
			return err
		}
		if after.Has(key.Fingerprint) {
			return fault.User(fault.Conflict, "err.detail.host.key_already_s_authorized_keys", map[string]string{"key": fmt.Sprint(key.Fingerprint), "value": fmt.Sprint(u.Name)}, "key %s is already in %s's authorized_keys", key.Fingerprint, u.Name)
		}
		if err := after.Add(key); err != nil {
			return err
		}
		add = append(add, key.Fingerprint)
	}
	for _, fp := range p.Enable {
		if err := after.Enable(fp); err != nil {
			return err
		}
	}
	for _, fp := range p.Disable {
		if err := after.Disable(fp); err != nil {
			return err
		}
	}
	for _, fp := range p.Remove {
		if err := after.Remove(fp); err != nil {
			return err
		}
	}
	if err := authkeys.CheckDelta(before, after, append(add, p.Enable...), append(append([]string{}, p.Disable...), p.Remove...)); err != nil {
		return err
	}
	backup := ""
	if content != "" {
		if backup, err = op.SaveBackup("authorized_keys", []byte(content)); err != nil {
			return err
		}
	}
	if err := op.Undo(ctx, journal.NewStep(undoKeysRestore, keysBackup{UID: u.UID, GID: u.GID, Home: u.Home, Backup: backup})); err != nil {
		return err
	}
	return k.Dropped.WriteKeys(ctx, cred, u.Home, after.Render())
}

// RegisterCompensators registers the authorized_keys restore.
func (k *Keys) RegisterCompensators(j *journal.Journal) {
	journal.Compensate(j, undoKeysRestore, func(ctx context.Context, b keysBackup) error {
		content := ""
		if b.Backup != "" {
			data, err := j.ReadBackup(b.Backup, "")
			if err != nil {
				return err
			}
			content = string(data)
		}
		return k.Dropped.WriteKeys(ctx, spi.Cred{UID: b.UID, GID: b.GID}, b.Home, content)
	})
}
