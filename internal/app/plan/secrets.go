package plan

import (
	"context"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/secretref"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// Secrets is the machine module of secret files: secret.version.seal
// encrypts a value the control service sends (inline, never persisted) into
// a version's file; secret.version.remove deletes a version's file. The
// path follows from the secret's name and version (secretref.VersionPath
// under the service secrets directory); no step names a path.
//
// The floor of remove holds whatever the control service decided: a file a
// unit drop-in refers to is not deleted (conflict), so a version still
// delivered to a service survives a prune even when the control service's
// records say otherwise.
type Secrets struct {
	Creds     spi.Creds
	Files     spi.Files
	UnitFiles spi.UnitFiles
	Layout    layout.Layout
}

const undoSecretRestore = "plan.secret.restore"

// secretBackup restores a removed version's ciphertext.
type secretBackup struct {
	Path   string `json:"path"`
	Backup string `json:"backup"`
}

// maxDropIn bounds a drop-in read by the remove floor.
const maxDropIn = 1 << 20

func (s *Secrets) Intents() []api.Intent {
	return []api.Intent{api.IntentSecretSeal, api.IntentSecretRemove}
}

// Check: a valid secret name and version; seal carries a bounded value
// and expects no file, remove carries no value.
func (s *Secrets) Check(st api.Step) error {
	if err := secretref.ValidName(st.Target); err != nil {
		return err
	}
	if st.Expect != "" {
		return fault.User(fault.Invalid, "err.detail.plan.intent_no_expect", map[string]string{"intent": string(st.Intent)}, "%s takes no expect", st.Intent)
	}
	if st.Intent == api.IntentSecretSeal {
		var p api.SecretSeal
		if err := decodeStrict(st.Payload, &p); err != nil {
			return fault.User(fault.Invalid, "err.detail.secret.seal_malformed", nil, "secret.version.seal: payload is malformed")
		}
		defer clear(p.Value)
		if p.Version < 1 {
			return fault.User(fault.Invalid, "err.detail.secret.version_min", map[string]string{"intent": string(st.Intent)}, "secret.version.seal: version must be at least 1")
		}
		if len(p.Value) == 0 || len(p.Value) > api.SecretMaxValue {
			return fault.User(fault.Invalid, "err.detail.secret.value_bounds", map[string]string{"max": fmt.Sprint(api.SecretMaxValue)}, "secret.version.seal: the value must be 1..%d bytes", api.SecretMaxValue)
		}
		return nil
	}
	var p api.SecretRemove
	if err := decodeStrict(st.Payload, &p); err != nil {
		return fault.User(fault.Invalid, "err.detail.plan.payload", nil, "secret.version.remove: %v", err)
	}
	if p.Version < 1 {
		return fault.User(fault.Invalid, "err.detail.secret.version_min", map[string]string{"intent": string(st.Intent)}, "secret.version.remove: version must be at least 1")
	}
	return nil
}

func (s *Secrets) file(name string, v int) string {
	return secretref.VersionPath(s.Layout.ServiceSecrets(), secretref.Ref{Name: name}, v)
}

// Run records the undo, then acts.
func (s *Secrets) Run(ctx context.Context, op *journal.Op, st api.Step) ([]machine.Owned, error) {
	if st.Intent == api.IntentSecretSeal {
		var p api.SecretSeal
		if err := decodeStrict(st.Payload, &p); err != nil {
			return nil, fault.User(fault.Invalid, "err.detail.secret.seal_malformed", nil, "secret.version.seal: payload is malformed")
		}
		defer clear(p.Value)
		return s.seal(ctx, op, st.Target, p)
	}
	var p api.SecretRemove
	if err := decodeStrict(st.Payload, &p); err != nil {
		return nil, err
	}
	if err := s.remove(ctx, op, st.Target, p.Version); err != nil {
		return nil, err
	}
	return []machine.Owned{machine.Removed(machine.KindCredFile, s.file(st.Target, p.Version))}, nil
}

// dirs is the directory chain of a secret, shallowest first.
func (s *Secrets) dirs(name string) []string {
	chain := []string{s.Layout.ServiceSecrets()}
	for p := name; p != "." && p != ""; p = path.Dir(p) {
		chain = append(chain, path.Join(s.Layout.ServiceSecrets(), p))
	}
	sort.Slice(chain, func(i, j int) bool { return len(chain[i]) < len(chain[j]) })
	return chain
}

// seal writes the version file; the ledger keeps only the ciphertext's
// sha256 (a cred-file is a secret kind).
func (s *Secrets) seal(ctx context.Context, op *journal.Op, name string, p api.SecretSeal) ([]machine.Owned, error) {
	f := s.file(name, p.Version)
	if ok, err := s.Files.Exists(f); err != nil || ok {
		if err != nil {
			return nil, err
		}
		return nil, fault.User(fault.Conflict, "err.detail.plan.version_of_secret_already_exists", map[string]string{"version": fmt.Sprint(p.Version), "secret": fmt.Sprint(name)}, "version %d of secret %s already exists", p.Version, name)
	}
	var created []string
	for _, d := range s.dirs(name) {
		ok, err := s.Files.Exists(d)
		if err != nil {
			return nil, err
		}
		if !ok {
			created = append([]string{d}, created...) // deepest first
		}
	}
	if len(created) > 0 {
		if err := op.Undo(ctx, journal.RemoveDirs(created)); err != nil {
			return nil, err
		}
	}
	for _, d := range s.dirs(name) {
		if err := s.Files.EnsureDir(d, 0o700, 0, 0); err != nil {
			return nil, err
		}
	}
	cipher, err := s.Creds.Encrypt(ctx, p.Value)
	if err != nil {
		return nil, fault.User(fault.ServiceFailed, "err.detail.plan.encrypt_secret", map[string]string{"secret": name}, "encrypt secret %s: %v", name, err)
	}
	if err := op.Undo(ctx, journal.RemoveFile(f)); err != nil {
		return nil, err
	}
	if err := s.Files.CreateExcl(f, cipher, 0o600, 0, 0); err != nil {
		return nil, err
	}
	if err := s.Creds.Check(ctx, cipher); err != nil {
		return nil, fault.User(fault.ServiceFailed, "err.detail.secret.does_not_decrypt", map[string]string{"secret": name, "version": fmt.Sprint(p.Version)}, "secret %s version %d does not decrypt: %v", name, p.Version, err)
	}
	return []machine.Owned{machine.Wrote(machine.KindCredFile, f, "", cipher)}, nil
}

func (s *Secrets) remove(ctx context.Context, op *journal.Op, name string, v int) error {
	f := s.file(name, v)
	cipher, _, err := s.Files.ReadFile(f, api.SecretMaxValue*4)
	if err != nil {
		if ok, xerr := s.Files.Exists(f); xerr == nil && !ok {
			return nil // already gone
		}
		return err
	}
	if unit, err := s.referrer(f); err != nil {
		return err
	} else if unit != "" {
		return fault.User(fault.Conflict, "err.detail.plan.version_secret_still_referred_drop", map[string]string{"version": fmt.Sprint(v), "secret": fmt.Sprint(name), "value": fmt.Sprint(unit)}, "version %d of secret %s is still referred to by a drop-in of %s", v, name, unit)
	}
	backup, err := op.SaveBackup("secret.cred", cipher)
	if err != nil {
		return err
	}
	if err := op.Undo(ctx, journal.NewStep(undoSecretRestore, secretBackup{Path: f, Backup: backup})); err != nil {
		return err
	}
	if err := s.Files.Remove(f); err != nil {
		return err
	}
	chain := s.dirs(name)
	for i := len(chain) - 1; i > 0; i-- { // the secrets directory itself stays
		_ = s.Files.RemoveEmptyDir(chain[i])
	}
	return nil
}

// referrer is a unit whose drop-in (any *.conf in <unit>.d of the unit
// directory) names file, or "".
func (s *Secrets) referrer(file string) (string, error) {
	dir := s.UnitFiles.Dir()
	names, err := s.Files.List(dir)
	if err != nil {
		return "", err
	}
	for _, n := range names {
		if !strings.HasSuffix(n, ".d") {
			continue
		}
		confs, err := s.Files.List(path.Join(dir, n))
		if err != nil {
			continue // not a directory
		}
		for _, c := range confs {
			if !strings.HasSuffix(c, ".conf") {
				continue
			}
			b, _, err := s.Files.ReadFile(path.Join(dir, n, c), maxDropIn)
			if err != nil {
				return "", err
			}
			if strings.Contains(string(b), file) {
				return strings.TrimSuffix(n, ".d"), nil
			}
		}
	}
	return "", nil
}

// RegisterCompensators registers the ciphertext restore (its directories
// are made again first).
func (s *Secrets) RegisterCompensators(j *journal.Journal) {
	journal.Compensate(j, undoSecretRestore, func(ctx context.Context, b secretBackup) error {
		data, err := j.ReadBackup(b.Backup, "")
		if err != nil {
			return err
		}
		rel := strings.TrimPrefix(path.Dir(b.Path), s.Layout.ServiceSecrets()+"/")
		for _, d := range s.dirs(rel) {
			if err := s.Files.EnsureDir(d, 0o700, 0, 0); err != nil {
				return err
			}
		}
		if ok, err := s.Files.Exists(b.Path); err != nil || ok {
			return err
		}
		return s.Files.CreateExcl(b.Path, data, 0o600, 0, 0)
	})
}
