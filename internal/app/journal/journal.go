// Package journal is the operation state machine that makes every write
// use case recoverable after a crash:
//
//	planned → prepared → applied → committed
//	   └──────────┴──────────┴──→ rolled_back
//
// Undo steps are persisted before the side effect they revert; recovery at
// daemon start either commits (when a Recoverer verifies the live state
// already matches the target) or replays undo in reverse.
package journal

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// States.
const (
	Planned    = "planned"
	Prepared   = "prepared"
	Applied    = "applied"
	Committed  = "committed"
	RolledBack = "rolled_back"
)

// Step is one persisted undo action.
type Step struct {
	Kind    string   `json:"kind"`
	Path    string   `json:"path,omitempty"`
	Backup  string   `json:"backup,omitempty"`
	SHA256  string   `json:"sha256,omitempty"`
	Mode    uint32   `json:"mode,omitempty"`
	UID     int      `json:"uid,omitempty"`
	GID     int      `json:"gid,omitempty"`
	Unit    string   `json:"unit,omitempty"`
	Backend string   `json:"backend,omitempty"`
	Name    string   `json:"name,omitempty"`
	Group   string   `json:"group,omitempty"`
	Shell   string   `json:"shell,omitempty"`
	Home    string   `json:"home,omitempty"`
	Paths   []string `json:"paths,omitempty"`
}

// Step kinds.
const (
	RestoreFile = "restore_file" // Path ← Backup (Backup=="" → remove Path)
	// Service steps run through the service's backend (Backend, Unit).
	ArtifactRestore = "artifact_restore" // Unit ← Backup (Backup=="" → remove airctl's artifact)
	ServiceStop     = "service_stop"
	ServiceStart    = "service_start"
	ServiceRestart  = "service_restart"
	ServiceEnable   = "service_enable"
	ServiceDisable  = "service_disable"
	UserDelete      = "user_delete"   // Name
	UserShell       = "user_shell"    // Name, Shell
	GroupDelete     = "group_delete"  // Name
	MemberRemove    = "member_remove" // Group, Name
	MemberAdd       = "member_add"    // Group, Name
	KeysRestore     = "keys_restore"  // Name(user) UID GID Home Backup ("" → empty file)
	RemoveDirs      = "remove_dirs"   // Paths (deepest first, only if empty)
	RemoveFile      = "remove_file"   // Path
)

// Effects executes undo steps (implemented by the app wiring over ports).
type Effects interface {
	Undo(ctx context.Context, s Step) error
}

// Recoverer decides at recovery whether an unfinished operation already
// reached its target (then commit runs in the same transaction as the
// state change). A nil Verify means "always roll back".
type Recoverer struct {
	Verify func(ctx context.Context, op port.Operation) (done bool, commit func(port.Tx) error, err error)
}

// Journal drives operations.
type Journal struct {
	Store      port.Store
	Effects    Effects
	Files      port.Files
	BackupRoot string // <state>/backups
	Now        func() time.Time
	Recoverers map[string]Recoverer
}

// Op is one running operation.
type Op struct {
	j    *Journal
	rec  port.Operation
	undo []Step
	seq  int
}

// ID returns the operation id.
func (o *Op) ID() string { return o.rec.ID }

// Record returns the persisted operation.
func (o *Op) Record() port.Operation { return o.rec }

func newID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return time.Now().UTC().Format("20060102T150405") + "-" + hex.EncodeToString(b[:])
}

// Begin records a planned operation. check runs in the same transaction
// (to reserve objects / reject conflicts atomically).
func (j *Journal) Begin(ctx context.Context, typ, subject string, uid uint32, plan any, check func(port.Tx) error) (*Op, error) {
	if _, ok := j.Recoverers[typ]; !ok {
		return nil, fmt.Errorf("operation type %s has no recoverer", typ)
	}
	pb, err := json.Marshal(plan)
	if err != nil {
		return nil, err
	}
	now := j.Now().Unix()
	o := &Op{j: j, rec: port.Operation{ID: newID(), Type: typ, Subject: subject, State: Planned, Plan: string(pb), Undo: "[]", PrincipalUID: uid, CreatedAt: now, UpdatedAt: now}}
	err = j.Store.Write(ctx, func(tx port.Tx) error {
		if check != nil {
			if err := check(tx); err != nil {
				return err
			}
		}
		return tx.InsertOp(o.rec)
	})
	if err != nil {
		return nil, err
	}
	crashpoint(typ, Planned)
	return o, nil
}

// BackupDir returns (creating) <state>/backups/<op id>.
func (o *Op) BackupDir() (string, error) {
	dir := path.Join(o.j.BackupRoot, o.rec.ID)
	if err := o.j.Files.EnsureDir(o.j.BackupRoot, 0o700, 0, 0); err != nil {
		return "", err
	}
	if err := o.j.Files.EnsureDir(dir, 0o700, 0, 0); err != nil {
		return "", err
	}
	return dir, nil
}

func (o *Op) save(ctx context.Context, fn func(port.Tx) error) error {
	ub, _ := json.Marshal(o.undo)
	o.rec.Undo = string(ub)
	o.rec.UpdatedAt = o.j.Now().Unix()
	return o.j.Store.Write(ctx, func(tx port.Tx) error {
		if err := tx.UpdateOp(o.rec); err != nil {
			return err
		}
		if fn != nil {
			return fn(tx)
		}
		return nil
	})
}

// Undo persists undo steps; call it BEFORE performing the matching effect.
func (o *Op) Undo(ctx context.Context, steps ...Step) error {
	o.undo = append(o.undo, steps...)
	return o.save(ctx, nil)
}

// Prepared marks that all undo material is in place.
func (o *Op) Prepared(ctx context.Context) error {
	o.rec.State = Prepared
	if err := o.save(ctx, nil); err != nil {
		return err
	}
	crashpoint(o.rec.Type, Prepared)
	return nil
}

// Applied marks that side effects were executed.
func (o *Op) Applied(ctx context.Context) error {
	o.rec.State = Applied
	if err := o.save(ctx, nil); err != nil {
		return err
	}
	crashpoint(o.rec.Type, Applied)
	return nil
}

// Commit finishes the operation; fn's database changes commit atomically
// with the state change.
func (o *Op) Commit(ctx context.Context, fn func(port.Tx) error) error {
	o.rec.State = Committed
	return o.save(ctx, fn)
}

// Abort replays undo in reverse and records rolled_back. It returns cause
// (joined with any undo failure).
func (o *Op) Abort(ctx context.Context, cause error) error {
	uerr, serr := o.rollback(ctx, cause)
	return errors.Join(cause, uerr, serr)
}

func (o *Op) rollback(ctx context.Context, cause error) (undoErr, saveErr error) {
	undoErr = o.j.replay(ctx, o.undo)
	o.rec.State = RolledBack
	msg := ""
	if cause != nil {
		msg = cause.Error()
	}
	if undoErr != nil {
		msg += " | undo: " + undoErr.Error()
	}
	o.rec.Error = msg
	saveErr = o.save(context.WithoutCancel(ctx), nil)
	return undoErr, saveErr
}

func (j *Journal) replay(ctx context.Context, steps []Step) error {
	var errs []error
	for i := len(steps) - 1; i >= 0; i-- {
		if err := j.Effects.Undo(ctx, steps[i]); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", steps[i].Kind, err))
		}
	}
	return errors.Join(errs...)
}

// RecoveryReport summarizes one recovery run.
type RecoveryReport struct {
	Committed  []string
	RolledBack []string
	Failed     []string
}

// Recover resolves every unfinished operation.
func (j *Journal) Recover(ctx context.Context) (RecoveryReport, error) {
	var rep RecoveryReport
	var ops []port.Operation
	if err := j.Store.Read(ctx, func(tx port.Tx) error {
		var err error
		ops, err = tx.UnfinishedOps()
		return err
	}); err != nil {
		return rep, err
	}
	for _, rec := range ops {
		o := &Op{j: j, rec: rec}
		if err := json.Unmarshal([]byte(rec.Undo), &o.undo); err != nil {
			rep.Failed = append(rep.Failed, rec.ID)
			continue
		}
		r := j.Recoverers[rec.Type]
		if r.Verify != nil && rec.State != Planned {
			done, commit, err := r.Verify(ctx, rec)
			if err == nil && done {
				if err := o.Commit(ctx, commit); err != nil {
					rep.Failed = append(rep.Failed, rec.ID)
				} else {
					rep.Committed = append(rep.Committed, rec.ID)
				}
				continue
			}
		}
		if uerr, serr := o.rollback(ctx, errors.New("recovered after crash")); uerr != nil || serr != nil {
			rep.Failed = append(rep.Failed, rec.ID)
			continue
		}
		rep.RolledBack = append(rep.RolledBack, rec.ID)
	}
	return rep, nil
}

// BackupFile snapshots abs into the operation's backup directory and
// returns the RestoreFile step that puts it back (or removes abs when it
// did not exist). The caller persists the step with Undo before writing.
func (o *Op) BackupFile(abs string) (Step, error) {
	data, fi, err := o.j.Files.ReadFile(abs, 16<<20)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Step{Kind: RestoreFile, Path: abs}, nil
		}
		return Step{}, err
	}
	dir, err := o.BackupDir()
	if err != nil {
		return Step{}, err
	}
	o.seq++
	b := path.Join(dir, fmt.Sprintf("%02d-%s", o.seq, path.Base(abs)))
	if err := o.j.Files.CreateExcl(b, data, 0o600, 0, 0); err != nil {
		return Step{}, err
	}
	sum := sha256.Sum256(data)
	return Step{Kind: RestoreFile, Path: abs, Backup: b, SHA256: hex.EncodeToString(sum[:]), Mode: fi.Mode, UID: int(fi.UID), GID: int(fi.GID)}, nil
}

// BackupArtifact keeps a copy of a service artifact (the body the backend
// uses now) and returns the step that reinstalls it. A nil body means
// "no airctl artifact": the step removes it.
func (o *Op) BackupArtifact(backend service.BackendKind, name string, body []byte) (Step, error) {
	st := Step{Kind: ArtifactRestore, Backend: string(backend), Unit: name}
	if body == nil {
		return st, nil
	}
	b, err := o.SaveBackup(name, body)
	if err != nil {
		return Step{}, err
	}
	st.Backup, st.SHA256 = b, service.TextDigest(body)
	return st, nil
}

// SaveBackup stores data under the backup directory and returns its path.
func (o *Op) SaveBackup(name string, data []byte) (string, error) {
	dir, err := o.BackupDir()
	if err != nil {
		return "", err
	}
	o.seq++
	b := path.Join(dir, fmt.Sprintf("%02d-%s", o.seq, name))
	return b, o.j.Files.CreateExcl(b, data, 0o600, 0, 0)
}
