package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/backupfmt"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/blobstore"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/blobstore/filesystem"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/blobstore/s3"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/blobstore/sftp"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/masterkey"
	ctlsqlite "github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/sqlite"
	ctlaudit "github.com/A1rcreach/AirCLI-CTL/internal/control/app/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/identity"
	ctlwiring "github.com/A1rcreach/AirCLI-CTL/internal/control/app/wiring"
	daudit "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/atomicfs"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/bounded"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/fsx"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/hashchain"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sqliteopen"
	"github.com/spf13/cobra"
)

const replaceConfirmPhrase = "REPLACE-HUB-DB"

func newBackupBlobStoreFactory(clk clock.Clock, idGen ids.IDs) *blobstore.Factory {
	return blobstore.NewFactory(clk, map[dbackup.TargetKind]blobstore.Opener{
		dbackup.TargetFilesystem: func(_ context.Context, tg dbackup.Target, _ []byte) (port.BlobStore, error) {
			cfg, err := dbackup.ParseFilesystemConfig(tg.ConfigJSON)
			if err != nil {
				return nil, err
			}
			return filesystem.Open(cfg, idGen)
		},
		dbackup.TargetS3: func(_ context.Context, tg dbackup.Target, sec []byte) (port.BlobStore, error) {
			return s3.Open(tg, sec, clk, idGen, s3.Options{})
		},
		dbackup.TargetSFTP: func(_ context.Context, tg dbackup.Target, sec []byte) (port.BlobStore, error) {
			return sftp.Open(tg, sec, idGen, sftp.Options{})
		},
	}, nil)
}

// credDirMasterKeyReader matches ctl-master / ctl-master-next in
// $CREDENTIALS_DIRECTORY against the snapshot's meta.master_key_id and
// refuses self-backup during an unpromoted master-key rotation window.
type credDirMasterKeyReader struct {
	dir string
	ids ids.IDs
}

func (r credDirMasterKeyReader) ReadForBackup(masterKeyID string) ([]byte, error) {
	if r.dir == "" {
		return nil, errors.New("master key: CREDENTIALS_DIRECTORY is not set")
	}
	nextExists, err := fsx.CredentialExists(r.dir, api.CTLMasterKeyNext)
	if err != nil {
		return nil, err
	}
	if nextExists {
		curRaw, err := fsx.ReadCredential(r.dir, api.CTLMasterKey, masterkey.Size)
		if err != nil {
			return nil, err
		}
		nextRaw, err := fsx.ReadCredential(r.dir, api.CTLMasterKeyNext, masterkey.Size)
		if err != nil {
			clear(curRaw)
			return nil, err
		}
		curKey, err1 := masterkey.New(curRaw, r.ids)
		nextKey, err2 := masterkey.New(nextRaw, r.ids)
		if err1 != nil || err2 != nil {
			clear(curRaw)
			clear(nextRaw)
			return nil, errors.New("master key: invalid credentials during rotation check")
		}
		if curKey.ID() != nextKey.ID() {
			clear(curRaw)
			clear(nextRaw)
			return nil, errors.New("master key: unpromoted rotation in progress; promote master key before Hub self-backup")
		}
		clear(nextRaw)
		if curKey.ID() != masterKeyID {
			clear(curRaw)
			return nil, fmt.Errorf("master key: snapshot key %s does not match active key %s", masterKeyID, curKey.ID())
		}
		return curRaw, nil
	}

	raw, err := fsx.ReadCredential(r.dir, api.CTLMasterKey, masterkey.Size)
	if err != nil {
		return nil, err
	}
	k, err := masterkey.New(raw, r.ids)
	if err != nil {
		clear(raw)
		return nil, err
	}
	if k.ID() != masterKeyID {
		clear(raw)
		return nil, fmt.Errorf("master key: snapshot key %s does not match loaded key %s", masterKeyID, k.ID())
	}
	return raw, nil
}

// ctlHubSnapshotter implements port.HubSnapshotter for the running control service.
type ctlHubSnapshotter struct {
	db      *ctlsqlite.DB
	dbPath  string
	cfgPath string
	tmpDir  string
}

func (h ctlHubSnapshotter) Snapshot(ctx context.Context, dst string) error {
	return h.db.Snapshot(ctx, dst)
}

func (h ctlHubSnapshotter) DBSizeBytes() (int64, error) {
	st, err := os.Stat(h.dbPath)
	if err != nil {
		return 0, err
	}
	total := st.Size()
	if wst, err := os.Stat(h.dbPath + "-wal"); err == nil {
		total += wst.Size()
	}
	return total, nil
}

func (h ctlHubSnapshotter) AvailableBytes(dir string) (int64, error) {
	return fsx.StatfsAvailable(dir)
}

func (h ctlHubSnapshotter) ServiceConfigPath() string { return h.cfgPath }

func (h ctlHubSnapshotter) TempDir() string {
	return h.tmpDir
}

func (h ctlHubSnapshotter) VerifySnapshotDB(ctx context.Context, dbPath string) (port.HubDBInfo, error) {
	return verifyHubSQLiteFile(ctx, dbPath)
}

// verifyHubSQLiteFile runs integrity_check, foreign_key_check, schema identity
// verification, and full audit hash chain verification on a standalone ctl.db file.
func verifyHubSQLiteFile(ctx context.Context, dbPath string) (port.HubDBInfo, error) {
	rawDB, err := sqliteopen.OpenWriter(dbPath)
	if err != nil {
		return port.HubDBInfo{}, err
	}
	defer rawDB.Close()

	var ic string
	if err := rawDB.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&ic); err != nil {
		return port.HubDBInfo{}, fmt.Errorf("integrity_check: %w", err)
	}
	if ic != "ok" {
		return port.HubDBInfo{}, fmt.Errorf("integrity_check failed: %s", ic)
	}

	fkRows, err := rawDB.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return port.HubDBInfo{}, fmt.Errorf("foreign_key_check: %w", err)
	}
	hasFKViolation := fkRows.Next()
	_ = fkRows.Close()
	if hasFKViolation {
		return port.HubDBInfo{}, errors.New("foreign_key_check failed")
	}

	if err := ctlsqlite.RequireCurrent(ctx, rawDB); err != nil {
		return port.HubDBInfo{}, err
	}
	schemaID, err := ctlsqlite.DBIdentity(ctx, rawDB)
	if err != nil {
		return port.HubDBInfo{}, err
	}
	wantSchema, err := ctlsqlite.SchemaIdentity(ctx)
	if err != nil {
		return port.HubDBInfo{}, err
	}
	if schemaID != wantSchema {
		return port.HubDBInfo{}, fmt.Errorf("schema identity mismatch: snapshot=%s binary=%s", schemaID, wantSchema)
	}

	var instID, mkID string
	if err := rawDB.QueryRowContext(ctx, "SELECT value FROM meta WHERE key='installation_id'").Scan(&instID); err != nil || instID == "" {
		return port.HubDBInfo{}, fmt.Errorf("missing meta.installation_id: %v", err)
	}
	if err := rawDB.QueryRowContext(ctx, "SELECT value FROM meta WHERE key='master_key_id'").Scan(&mkID); err != nil || mkID == "" {
		return port.HubDBInfo{}, fmt.Errorf("missing meta.master_key_id: %v", err)
	}

	_ = rawDB.Close()
	// Verify complete audit hash chain using the control plane's own audit.Log.Verify.
	ctlDB, err := ctlsqlite.Open(dbPath, mkID)
	if err != nil {
		return port.HubDBInfo{}, fmt.Errorf("open ctl.db for audit verify: %w", err)
	}
	defer ctlDB.Close()
	alog := &ctlaudit.Log{Store: ctlwiring.View(ctlDB, ctlwiring.AuditRepo), Clock: clock.System{}}
	prev, err := alog.Verify(ctx)
	if err != nil {
		return port.HubDBInfo{}, err
	}
	var lastSeq int64
	if err := ctlDB.Read(ctx, func(tx port.Tx) error {
		last, err := tx.LastAudit()
		if err != nil {
			return err
		}
		lastSeq = last.Seq
		if last.Seq == 0 {
			prev = hashchain.Genesis
		}
		return nil
	}); err != nil {
		return port.HubDBInfo{}, err
	}

	return port.HubDBInfo{
		InstallationID: instID,
		MasterKeyID:    mkID,
		SchemaIdentity: schemaID,
		AuditAnchor:    port.AuditAnchor{Seq: lastSeq, Hash: prev},
	}, nil
}

// attachBackupOfflineCommands attaches offline disaster-recovery commands at
// the cmd/airctl composition root (RootLevel) so internal/cli never imports
// crypto/storage adapters.
func attachBackupOfflineCommands(root *cobra.Command) {
	var backupGroup *cobra.Command
	for _, c := range root.Commands() {
		if c.Name() == "backup" {
			backupGroup = c
			break
		}
	}
	if backupGroup == nil {
		return
	}
	backupGroup.AddCommand(offlineRestoreHubCmd(), offlineVerifyCmd())
	for _, c := range backupGroup.Commands() {
		if c.Name() == "recovery-key" {
			c.AddCommand(offlineRecoveryKeyConvertCmd())
			break
		}
	}
}

type restoreHubOptions struct {
	FromDir              string
	SnapshotID           string
	LatestVerified       bool
	RecoveryKeyFile      string
	RecoveryKeyStdin     bool
	MnemonicStdin        bool
	PassphraseFile       string
	TargetDB             string
	ReplaceExisting      bool
	ConfirmReplace       string
	NewMasterKeyOut      string
	DrillOnly            bool
	Stdin                io.Reader
	MaxDecompressedBytes int64
	renameFile           func(oldpath, newpath string) error
}

const defaultMaxRestoreTarBytes int64 = 16 << 30 // 16 GiB

type restoreCountingReader struct {
	r io.Reader
	n *int64
}

func (c *restoreCountingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	*c.n += int64(n)
	return n, err
}

type limitedWriter struct {
	w     io.Writer
	max   int64
	total int64
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.total+int64(len(p)) > l.max {
		return 0, fmt.Errorf("decompressed snapshot exceeds maximum allowed size (%d bytes)", l.max)
	}
	n, err := l.w.Write(p)
	l.total += int64(n)
	return n, err
}

type restoreHubReport struct {
	SnapshotID     string
	InstallationID string
	OldMasterKeyID string
	NewMasterKeyID string
	AuditSeq       int64
	AuditHash      string
	DrillOnly      bool
}

func runRestoreHub(ctx context.Context, opts restoreHubOptions) (restoreHubReport, error) {
	if (opts.SnapshotID == "") == (!opts.LatestVerified) {
		return restoreHubReport{}, errors.New("specify exactly one of --snapshot or --latest-verified")
	}
	if !opts.DrillOnly && opts.TargetDB == "" {
		return restoreHubReport{}, errors.New("--target-db is required unless --drill-only is set")
	}
	if !opts.DrillOnly && strings.TrimSpace(opts.NewMasterKeyOut) == "" {
		return restoreHubReport{}, errors.New("--new-master-key-out is required unless --drill-only is set")
	}

	// Read recovery key material (never via CLI plaintext flag).
	seed, err := loadRecoverySeed(opts.RecoveryKeyFile, opts.RecoveryKeyStdin || opts.MnemonicStdin, opts.PassphraseFile, opts.Stdin)
	if err != nil {
		return restoreHubReport{}, err
	}
	defer clear(seed)

	// Open source store (supports file:///path or plain directory path).
	fromPath := strings.TrimPrefix(opts.FromDir, "file://")
	idGen := ids.Random{Clock: clock.System{}}
	store, err := filesystem.Open(dbackup.FilesystemConfig{Path: fromPath}, idGen)
	if err != nil {
		return restoreHubReport{}, err
	}

	// Locate snapshot object and manifest.
	var objKey, manKey string
	var latestTS int64
	for meta, err := range store.List(ctx, "") {
		if err != nil {
			return restoreHubReport{}, err
		}
		if !strings.HasSuffix(meta.Key, ".manifest.json") {
			continue
		}
		rc, _, err := store.GetStream(ctx, meta.Key)
		if err != nil {
			return restoreHubReport{}, err
		}
		raw, rerr := bounded.ReadAll(rc, 128*1024)
		_ = rc.Close()
		if rerr != nil {
			return restoreHubReport{}, rerr
		}
		m, merr := backupfmt.UnmarshalManifest(raw)
		if merr != nil {
			continue
		}
		if opts.SnapshotID != "" {
			if m.SnapshotID == opts.SnapshotID {
				objKey = m.ObjectKey
				manKey = meta.Key
				break
			}
		} else if opts.LatestVerified && m.CreatedAt >= latestTS {
			latestTS = m.CreatedAt
			objKey = m.ObjectKey
			manKey = meta.Key
		}
	}
	if objKey == "" || manKey == "" {
		return restoreHubReport{}, errors.New("matching backup snapshot not found in target")
	}

	// Load manifest for payload_sha256 verification.
	mrc, _, err := store.GetStream(ctx, manKey)
	if err != nil {
		return restoreHubReport{}, err
	}
	mraw, err := bounded.ReadAll(mrc, 128*1024)
	_ = mrc.Close()
	if err != nil {
		return restoreHubReport{}, err
	}
	manifest, err := backupfmt.UnmarshalManifest(mraw)
	if err != nil {
		return restoreHubReport{}, err
	}

	// Fail-closed check before writing if not drill-only.
	if !opts.DrillOnly {
		if err := atomicfs.CheckNoCollision(opts.TargetDB, opts.NewMasterKeyOut); err != nil {
			return restoreHubReport{}, fmt.Errorf("target database and new master key paths collide: %w", err)
		}
		if st, err := os.Stat(opts.TargetDB); err == nil && st.Size() > 0 {
			if !opts.ReplaceExisting || opts.ConfirmReplace != replaceConfirmPhrase {
				return restoreHubReport{}, fmt.Errorf("target database %s exists and is non-empty; pass --replace-existing and --confirm-replace %s to overwrite", opts.TargetDB, replaceConfirmPhrase)
			}
		}
	}

	// Stream decrypt to isolated temporary sandbox.
	sandboxDir, err := os.MkdirTemp("", "airctl-restore-hub-*")
	if err != nil {
		return restoreHubReport{}, err
	}
	_ = os.Chmod(sandboxDir, 0o700)
	defer os.RemoveAll(sandboxDir)

	rc, _, err := store.GetStream(ctx, objKey)
	if err != nil {
		return restoreHubReport{}, err
	}
	defer rc.Close()

	maxDecomp := opts.MaxDecompressedBytes
	if maxDecomp <= 0 {
		maxDecomp = defaultMaxRestoreTarBytes
	}

	cipherHash := sha256.New()
	var cipherBytes int64
	cipherReader := &restoreCountingReader{r: io.TeeReader(rc, cipherHash), n: &cipherBytes}

	pr, pw := io.Pipe()
	type decodeOut struct {
		res backupfmt.HubDecodeResult
		err error
	}
	decCh := make(chan decodeOut, 1)
	go func() {
		lw := &limitedWriter{w: pw, max: maxDecomp}
		res, derr := backupfmt.DecodeHubStream(cipherReader, lw, seed)
		_ = pw.CloseWithError(derr)
		decCh <- decodeOut{res: res, err: derr}
	}()

	// Stream-extract ctl.db and audit-anchor.json directly into sandboxDir.
	sandboxDB := filepath.Join(sandboxDir, "ctl.db")
	var tarAnchor *port.AuditAnchor
	var tarErr error
	tr := tar.NewReader(pr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			tarErr = fmt.Errorf("read snapshot tar: %w", err)
			break
		}
		switch hdr.Name {
		case "ctl.db":
			f, err := os.OpenFile(sandboxDB, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
			if err != nil {
				tarErr = err
				break
			}
			_, cerr := io.Copy(f, tr)
			serr := f.Close()
			if cerr != nil {
				tarErr = cerr
			} else if serr != nil {
				tarErr = serr
			}
		case "audit-anchor.json":
			b, err := bounded.ReadAll(tr, 64*1024)
			if err != nil {
				tarErr = err
				break
			}
			var a port.AuditAnchor
			if err := json.Unmarshal(b, &a); err != nil {
				tarErr = err
				break
			}
			tarAnchor = &a
		}
		if tarErr != nil {
			break
		}
	}
	if tarErr != nil {
		_ = pr.CloseWithError(tarErr)
	} else {
		_, _ = io.Copy(io.Discard, pr)
		_ = pr.Close()
	}

	decOut := <-decCh
	decRes := decOut.res
	defer clear(decRes.MasterKeyRaw)
	if decOut.err != nil {
		return restoreHubReport{}, fmt.Errorf("decrypt snapshot: %w", decOut.err)
	}
	if tarErr != nil {
		return restoreHubReport{}, tarErr
	}
	_, _ = io.Copy(io.Discard, cipherReader)

	if decRes.Header.SnapshotID != manifest.SnapshotID {
		return restoreHubReport{}, fmt.Errorf("snapshot id mismatch: header=%s manifest=%s", decRes.Header.SnapshotID, manifest.SnapshotID)
	}
	if decRes.HeaderSHA256 != manifest.HeaderSHA256 {
		return restoreHubReport{}, fmt.Errorf("header sha256 mismatch: got %s want %s", decRes.HeaderSHA256, manifest.HeaderSHA256)
	}
	gotCipherSHA := hex.EncodeToString(cipherHash.Sum(nil))
	if gotCipherSHA != manifest.CiphertextSHA256 {
		return restoreHubReport{}, fmt.Errorf("ciphertext sha256 mismatch: got %s want %s", gotCipherSHA, manifest.CiphertextSHA256)
	}
	if cipherBytes != manifest.CiphertextBytes {
		return restoreHubReport{}, fmt.Errorf("ciphertext bytes mismatch: got %d want %d", cipherBytes, manifest.CiphertextBytes)
	}
	if decRes.PayloadSHA256 != manifest.PayloadSHA256 {
		return restoreHubReport{}, fmt.Errorf("payload sha256 mismatch: got %s want %s", decRes.PayloadSHA256, manifest.PayloadSHA256)
	}

	// Verify sandbox DB integrity, schema identity, and audit chain.
	dbInfo, err := verifyHubSQLiteFile(ctx, sandboxDB)
	if err != nil {
		return restoreHubReport{}, fmt.Errorf("sandbox db verification failed: %w", err)
	}
	if decRes.Header.SchemaIdentity != nil && dbInfo.SchemaIdentity != *decRes.Header.SchemaIdentity {
		return restoreHubReport{}, errors.New("snapshot schema_identity does not match extracted database")
	}
	if decRes.Header.AuditAnchor != nil && (dbInfo.AuditAnchor.Seq != decRes.Header.AuditAnchor.Seq || dbInfo.AuditAnchor.Hash != decRes.Header.AuditAnchor.Hash) {
		return restoreHubReport{}, errors.New("audit chain anchor mismatch against header")
	}
	if tarAnchor != nil && (dbInfo.AuditAnchor.Seq != tarAnchor.Seq || dbInfo.AuditAnchor.Hash != tarAnchor.Hash) {
		return restoreHubReport{}, errors.New("audit chain anchor mismatch against audit-anchor.json")
	}
	if dbInfo.InstallationID != decRes.Header.InstallationID {
		return restoreHubReport{}, errors.New("installation_id mismatch between header and ctl.db")
	}

	rep := restoreHubReport{
		SnapshotID:     manifest.SnapshotID,
		InstallationID: dbInfo.InstallationID,
		OldMasterKeyID: decRes.MasterKeyID,
		AuditSeq:       dbInfo.AuditAnchor.Seq,
		AuditHash:      dbInfo.AuditAnchor.Hash,
		DrillOnly:      opts.DrillOnly,
	}
	if opts.DrillOnly {
		return rep, nil
	}

	// Regenerate a brand-new ctl-master and reseal all port.SealedColumns.
	oldKey, err := masterkey.New(decRes.MasterKeyRaw, idGen)
	if err != nil {
		return restoreHubReport{}, err
	}
	newRaw := idGen.Secret(masterkey.Size)
	defer clear(newRaw)
	newKey, err := masterkey.New(newRaw, idGen)
	if err != nil {
		return restoreHubReport{}, err
	}

	db, err := ctlsqlite.Open(sandboxDB, oldKey.ID())
	if err != nil {
		return restoreHubReport{}, fmt.Errorf("open sandbox ctl.db: %w", err)
	}
	if err := db.Write(ctx, func(tx port.Tx) error {
		if err := identity.ResealAll(tx, oldKey, newKey, newKey.ID()); err != nil {
			return err
		}
		// Preserve meta.installation_id verbatim.
		return tx.PutInstallationID(dbInfo.InstallationID)
	}); err != nil {
		_ = db.Close()
		return restoreHubReport{}, fmt.Errorf("reseal restored database: %w", err)
	}

	// Append backup.restore_hub audit record.
	auditLog := &ctlaudit.Log{
		Store: ctlwiring.View(db, ctlwiring.AuditRepo),
		Clock: clock.System{},
	}
	seq, err := auditLog.Append(ctx, daudit.Record{
		RequestID:  idGen.New(),
		Phase:      daudit.Result,
		Account:    "offline-restore",
		Via:        "cli",
		Op:         "backup.restore_hub",
		Decision:   "allow",
		Rule:       "offline/restore-hub",
		Outcome:    "ok",
		Detail:     fmt.Sprintf("restored snapshot %s (anchor seq=%d)", manifest.SnapshotID, dbInfo.AuditAnchor.Seq),
		ReasonCode: "restore_hub",
	})
	if err != nil {
		_ = db.Close()
		return restoreHubReport{}, fmt.Errorf("append restore audit record: %w", err)
	}
	if err := db.Close(); err != nil {
		return restoreHubReport{}, err
	}

	// Stage -> Verify (reverse self-check) -> Commit -> Compensate ceremony.
	renameFn := opts.renameFile
	if renameFn == nil {
		renameFn = os.Rename
	}
	if _, err := (atomicfs.Ceremony[*stagedRestore, struct{}]{
		Stage: func(context.Context) (*stagedRestore, error) {
			targetDir := filepath.Dir(opts.TargetDB)
			if err := os.MkdirAll(targetDir, 0o700); err != nil {
				return nil, err
			}
			keyDir := filepath.Dir(opts.NewMasterKeyOut)
			if err := os.MkdirAll(keyDir, 0o700); err != nil {
				return nil, err
			}
			if err := atomicfs.CheckNoCollision(opts.TargetDB, opts.NewMasterKeyOut); err != nil {
				return nil, fmt.Errorf("target database and new master key paths collide: %w", err)
			}
			keyStage := filepath.Join(keyDir, fmt.Sprintf(".ctl-master-%s.stage", newKey.ID()))
			dbStage := filepath.Join(targetDir, fmt.Sprintf(".ctl-db-%s.stage", newKey.ID()))
			if err := atomicfs.WriteFile(keyStage, newRaw, 0o600); err != nil {
				return nil, fmt.Errorf("stage new master key: %w", err)
			}
			if err := atomicfs.CopyFile(sandboxDB, dbStage, 0o600); err != nil {
				_ = os.Remove(keyStage)
				return nil, fmt.Errorf("stage restored database: %w", err)
			}
			return &stagedRestore{dbStage: dbStage, keyStage: keyStage}, nil
		},
		Verify: func(vctx context.Context, st *stagedRestore) error {
			// Reverse self-check: prove the staged master key file on disk
			// actually AEAD-unseals the staged database's sealed columns
			// before replacing either live target.
			verifyRaw, err := os.ReadFile(st.keyStage)
			if err != nil {
				return fmt.Errorf("reverse self-check read staged master key: %w", err)
			}
			defer clear(verifyRaw)
			verifyKey, err := masterkey.New(verifyRaw, idGen)
			if err != nil {
				return fmt.Errorf("reverse self-check parse staged master key: %w", err)
			}
			if verifyKey.ID() != newKey.ID() {
				return fmt.Errorf("reverse self-check master key id mismatch: got %s, want %s", verifyKey.ID(), newKey.ID())
			}
			vdb, err := ctlsqlite.Open(st.dbStage, verifyKey.ID())
			if err != nil {
				return fmt.Errorf("reverse self-check open staged database: %w", err)
			}
			var gotInstallID, gotMasterKeyID string
			var sealedCount int
			readErr := vdb.Read(vctx, func(tx port.Tx) error {
				var rerr error
				gotInstallID, rerr = tx.InstallationID()
				if rerr != nil {
					return rerr
				}
				gotMasterKeyID, rerr = tx.MasterKeyID()
				if rerr != nil {
					return rerr
				}
				recs, rerr := tx.SealedRecords()
				if rerr != nil {
					return fmt.Errorf("list sealed records: %w", rerr)
				}
				sealedCount = len(recs)
				for _, rec := range recs {
					plain, oerr := verifyKey.Open(rec.Binding, rec.Sealed)
					if oerr != nil {
						return fmt.Errorf("unseal %s.%s[%s]: %w", rec.Binding.Table, rec.Column, rec.Binding.Row, oerr)
					}
					clear(plain)
				}
				return nil
			})
			closeErr := vdb.Close()
			_ = os.Remove(st.dbStage + "-wal")
			_ = os.Remove(st.dbStage + "-shm")
			if readErr != nil {
				return fmt.Errorf("reverse self-check read staged database: %w", readErr)
			}
			if closeErr != nil {
				return fmt.Errorf("reverse self-check close staged database: %w", closeErr)
			}
			if gotInstallID != dbInfo.InstallationID {
				return fmt.Errorf("reverse self-check installation_id mismatch: got %q, want %q", gotInstallID, dbInfo.InstallationID)
			}
			if gotMasterKeyID != verifyKey.ID() {
				return fmt.Errorf("reverse self-check stored master_key_id mismatch: got %q, want %q", gotMasterKeyID, verifyKey.ID())
			}
			if sealedCount == 0 {
				probeBinding := port.Binding{Table: "backup_targets", Row: "_verify-probe", Purpose: "backup-target-secret"}
				ct, serr := verifyKey.Seal(probeBinding, []byte("ok"))
				if serr != nil {
					return fmt.Errorf("reverse self-check key seal probe: %w", serr)
				}
				pt, oerr := verifyKey.Open(probeBinding, ct)
				if oerr != nil {
					return fmt.Errorf("reverse self-check key open probe: %w", oerr)
				}
				ok := string(pt) == "ok"
				clear(pt)
				if !ok {
					return errors.New("reverse self-check key round-trip probe mismatch")
				}
			}
			return nil
		},
		Commit: func(_ context.Context, st *stagedRestore) (struct{}, error) {
			// 1. If a live master key already exists, preserve an immutable sibling backup first.
			if _, err := os.Stat(opts.NewMasterKeyOut); err == nil {
				prevKey := filepath.Join(filepath.Dir(opts.NewMasterKeyOut), fmt.Sprintf(".ctl-master.prev-%s", idGen.New()))
				if err := atomicfs.CopyFile(opts.NewMasterKeyOut, prevKey, 0o600); err != nil {
					return struct{}{}, fmt.Errorf("backup existing master key: %w", err)
				}
				if err := atomicfs.SyncDir(filepath.Dir(opts.NewMasterKeyOut)); err != nil {
					return struct{}{}, fmt.Errorf("sync master key directory after backup: %w", err)
				}
				st.prevKey = prevKey
			} else if !errors.Is(err, os.ErrNotExist) {
				return struct{}{}, fmt.Errorf("stat existing master key: %w", err)
			}
			// 2. keyStage is already fsynced on disk (staged in Stage and verified in Verify).
			// 3. Move existing WAL/SHM sidecars aside (never delete them before the DB is
			// published) and publish TargetDB BEFORE touching live NewMasterKeyOut.
			dbDir := filepath.Dir(opts.TargetDB)
			for _, suffix := range []string{"-wal", "-shm"} {
				orig := opts.TargetDB + suffix
				if _, err := os.Lstat(orig); errors.Is(err, os.ErrNotExist) {
					continue
				} else if err != nil {
					return struct{}{}, errors.Join(fmt.Errorf("stat sidecar %s: %w", orig, err), st.restoreSidecars())
				}
				staged := filepath.Join(dbDir, fmt.Sprintf(".%s.prev-%s", strings.TrimPrefix(suffix, "-"), idGen.New()))
				if err := os.Rename(orig, staged); err != nil {
					return struct{}{}, errors.Join(fmt.Errorf("stash sidecar %s: %w", orig, err), st.restoreSidecars())
				}
				st.sidecars = append(st.sidecars, stashedSidecar{orig: orig, staged: staged})
			}
			if len(st.sidecars) > 0 {
				if err := atomicfs.SyncDir(dbDir); err != nil {
					return struct{}{}, errors.Join(fmt.Errorf("sync database directory after stashing sidecars: %w", err), st.restoreSidecars())
				}
			}
			if err := renameFn(st.dbStage, opts.TargetDB); err != nil {
				return struct{}{}, errors.Join(fmt.Errorf("publish restored database: %w", err), st.restoreSidecars())
			}
			st.dbPublished = true
			// The restored DB is live: the old sidecars must never be replayed onto it.
			sidecarErr := st.dropSidecars()
			if err := atomicfs.SyncDir(dbDir); err != nil {
				return struct{}{}, errors.Join(fmt.Errorf("sync database directory (restored database is live at %s; %s): %w", opts.TargetDB, st.recoveryHint(), err), sidecarErr)
			}
			// 4. Only after TargetDB is live, replace NewMasterKeyOut.
			if err := renameFn(st.keyStage, opts.NewMasterKeyOut); err != nil {
				return struct{}{}, errors.Join(fmt.Errorf("publish new master key (restored database is live at %s; %s): %w", opts.TargetDB, st.recoveryHint(), err), sidecarErr)
			}
			if err := atomicfs.SyncDir(filepath.Dir(opts.NewMasterKeyOut)); err != nil {
				return struct{}{}, errors.Join(fmt.Errorf("sync master key directory (restored database is live at %s; %s): %w", opts.TargetDB, st.recoveryHint(), err), sidecarErr)
			}
			// 5. Commit fully succeeded: drop the old master key backup.
			if st.prevKey != "" {
				if err := os.Remove(st.prevKey); err != nil && !errors.Is(err, os.ErrNotExist) {
					return struct{}{}, errors.Join(fmt.Errorf("remove old master key backup %s: %w", st.prevKey, err), sidecarErr)
				}
				st.prevKey = ""
				if err := atomicfs.SyncDir(filepath.Dir(opts.NewMasterKeyOut)); err != nil {
					return struct{}{}, errors.Join(fmt.Errorf("sync master key directory after removing old master key backup: %w", err), sidecarErr)
				}
			}
			return struct{}{}, sidecarErr
		},
		Compensate: func(_ context.Context, st *stagedRestore, _ error) error {
			_ = os.Remove(st.dbStage + "-wal")
			_ = os.Remove(st.dbStage + "-shm")
			if st.dbPublished {
				// TargetDB already holds the restored DB sealed with newKey:
				// NEVER delete keyStage or prevKey so recovery is always possible.
				return st.dropSidecars()
			}
			_ = os.Remove(st.keyStage)
			_ = os.Remove(st.dbStage)
			if st.prevKey != "" {
				_ = os.Remove(st.prevKey)
			}
			// Sidecars were restored by Commit on the failure path; if that
			// rollback failed they stay stashed for manual recovery.
			return nil
		},
	}).Run(ctx); err != nil {
		return restoreHubReport{}, err
	}

	rep.NewMasterKeyID = newKey.ID()
	rep.AuditSeq = seq
	return rep, nil
}

// stagedRestore tracks the files of one offline restore commit.
type stagedRestore struct {
	dbStage     string
	keyStage    string
	prevKey     string
	dbPublished bool
	sidecars    []stashedSidecar
}

// stashedSidecar is a live TargetDB WAL/SHM sidecar moved aside before the
// restored database is published, so a failed publish can put it back.
type stashedSidecar struct {
	orig   string
	staged string
}

// restoreSidecars renames every stashed sidecar back to its original path and
// syncs the directories involved. Stashed entries that could not be restored
// stay recorded so they are not mistaken for garbage.
func (st *stagedRestore) restoreSidecars() error {
	var errs []error
	var left []stashedSidecar
	dirs := map[string]struct{}{}
	for _, sc := range st.sidecars {
		if err := os.Rename(sc.staged, sc.orig); err != nil {
			errs = append(errs, fmt.Errorf("restore sidecar %s from %s: %w", sc.orig, sc.staged, err))
			left = append(left, sc)
			continue
		}
		dirs[filepath.Dir(sc.orig)] = struct{}{}
	}
	st.sidecars = left
	for d := range dirs {
		if err := atomicfs.SyncDir(d); err != nil {
			errs = append(errs, fmt.Errorf("sync directory %s after restoring sidecars: %w", d, err))
		}
	}
	return errors.Join(errs...)
}

// dropSidecars deletes stashed old sidecars after the restored DB is live.
func (st *stagedRestore) dropSidecars() error {
	var errs []error
	dirs := map[string]struct{}{}
	for _, sc := range st.sidecars {
		if err := os.Remove(sc.staged); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove stashed sidecar %s: %w", sc.staged, err))
			continue
		}
		dirs[filepath.Dir(sc.staged)] = struct{}{}
	}
	st.sidecars = nil
	for d := range dirs {
		if err := atomicfs.SyncDir(d); err != nil {
			errs = append(errs, fmt.Errorf("sync directory %s after removing stashed sidecars: %w", d, err))
		}
	}
	return errors.Join(errs...)
}

// recoveryHint names the files kept for manual recovery after the restored DB
// went live but the new master key was not durably published.
func (st *stagedRestore) recoveryHint() string {
	hint := "recoverable new master key preserved at " + st.keyStage
	if st.prevKey != "" {
		hint += "; previous master key backup preserved at " + st.prevKey
	}
	return hint
}

func loadRecoverySeed(keyFile string, fromStdin bool, passFile string, stdin io.Reader) ([]byte, error) {
	var raw []byte
	var err error
	defer func() { clear(raw) }()
	switch {
	case keyFile != "":
		raw, err = os.ReadFile(keyFile)
	case fromStdin:
		if stdin == nil {
			stdin = os.Stdin
		}
		raw, err = bounded.ReadAll(stdin, 64*1024)
	default:
		return nil, errors.New("one of --recovery-key-file, --recovery-key-stdin, or --mnemonic-stdin is required")
	}
	if err != nil {
		return nil, err
	}
	var pass []byte
	if passFile != "" {
		pb, err := os.ReadFile(passFile)
		if err != nil {
			return nil, err
		}
		pass = bytes.TrimSpace(pb)
		defer clear(pass)
	}
	return backupfmt.ParseCarrier(string(raw), pass)
}

func offlineRestoreHubCmd() *cobra.Command {
	var opts restoreHubOptions
	c := &cobra.Command{
		Use:   "restore-hub",
		Short: "offline bare-metal restore of a Hub control-plane ACBK snapshot",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			opts.Stdin = cmd.InOrStdin()
			rep, err := runRestoreHub(cmd.Context(), opts)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "snapshot=%s installation_id=%s old_master=%s new_master=%s audit_seq=%d drill_only=%v\n",
				rep.SnapshotID, rep.InstallationID, rep.OldMasterKeyID, rep.NewMasterKeyID, rep.AuditSeq, rep.DrillOnly)
			return nil
		},
	}
	c.Flags().StringVar(&opts.FromDir, "from", "", "source target URI (file:///path)")
	c.Flags().StringVar(&opts.SnapshotID, "snapshot", "", "snapshot ID to restore")
	c.Flags().BoolVar(&opts.LatestVerified, "latest-verified", false, "restore the newest snapshot in target")
	c.Flags().StringVar(&opts.RecoveryKeyFile, "recovery-key-file", "", "file containing offline recovery key carrier")
	c.Flags().BoolVar(&opts.RecoveryKeyStdin, "recovery-key-stdin", false, "read offline recovery key carrier from stdin")
	c.Flags().BoolVar(&opts.MnemonicStdin, "mnemonic-stdin", false, "read 24-word BIP-39 recovery mnemonic from stdin")
	c.Flags().StringVar(&opts.PassphraseFile, "passphrase-file", "", "file containing passphrase for airkp1 protected key")
	c.Flags().StringVar(&opts.TargetDB, "target-db", installLayout().ControlDB(), "destination ctl.db path")
	c.Flags().BoolVar(&opts.ReplaceExisting, "replace-existing", false, "allow replacing a non-empty target ctl.db")
	c.Flags().StringVar(&opts.ConfirmReplace, "confirm-replace", "", "confirmation phrase ("+replaceConfirmPhrase+") required with --replace-existing")
	c.Flags().StringVar(&opts.NewMasterKeyOut, "new-master-key-out", "", "0600 output path for regenerated ctl-master bytes (required unless --drill-only)")
	c.Flags().BoolVar(&opts.DrillOnly, "drill-only", false, "decrypt and verify in an isolated sandbox without writing target-db")
	_ = c.MarkFlagRequired("from")
	return c
}

func offlineVerifyCmd() *cobra.Command {
	var fromDir, keyFile, passFile string
	var keyStdin, mnemStdin bool
	c := &cobra.Command{
		Use:   "verify SNAPSHOT_ID",
		Short: "offline recovery-key decryption drill in an isolated sandbox",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			rep, err := runRestoreHub(cmd.Context(), restoreHubOptions{
				FromDir:          fromDir,
				SnapshotID:       a[0],
				RecoveryKeyFile:  keyFile,
				RecoveryKeyStdin: keyStdin,
				MnemonicStdin:    mnemStdin,
				PassphraseFile:   passFile,
				DrillOnly:        true,
				Stdin:            cmd.InOrStdin(),
			})
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "verified_restore snapshot=%s installation_id=%s audit_seq=%d\n",
				rep.SnapshotID, rep.InstallationID, rep.AuditSeq)
			return nil
		},
	}
	c.Flags().StringVar(&fromDir, "from", "", "source target URI (file:///path)")
	c.Flags().StringVar(&keyFile, "recovery-key-file", "", "file containing offline recovery key carrier")
	c.Flags().BoolVar(&keyStdin, "recovery-key-stdin", false, "read recovery key carrier from stdin")
	c.Flags().BoolVar(&mnemStdin, "mnemonic-stdin", false, "read 24-word recovery mnemonic from stdin")
	c.Flags().StringVar(&passFile, "passphrase-file", "", "file containing passphrase for airkp1 protected key")
	_ = c.MarkFlagRequired("from")
	return c
}

func offlineRecoveryKeyConvertCmd() *cobra.Command {
	var inFile, passFile, toFmt, protectPassFile, outFile string
	var fromStdin bool
	c := &cobra.Command{
		Use:   "convert",
		Short: "locally convert between airk1 Bech32, 24-word BIP-39 mnemonic, and airkp1 protected carriers",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			seed, err := loadRecoverySeed(inFile, fromStdin, passFile, cmd.InOrStdin())
			if err != nil {
				return err
			}
			defer clear(seed)
			rc := &backupfmt.RecoveryCodec{IDs: ids.Random{Clock: clock.System{}}}
			var out string
			switch toFmt {
			case "bech32":
				out, err = rc.EncodeBech32(seed)
			case "mnemonic":
				out, err = rc.EncodeMnemonic(seed)
			case "protected":
				if protectPassFile == "" {
					return errors.New("--protect-passphrase-file is required for --to protected")
				}
				pb, rerr := os.ReadFile(protectPassFile)
				if rerr != nil {
					return rerr
				}
				pass := bytes.TrimSpace(pb)
				defer clear(pass)
				out, err = rc.WrapPassphrase(seed, pass)
			default:
				return fmt.Errorf("invalid --to format %q (want bech32, mnemonic, or protected)", toFmt)
			}
			if err != nil {
				return err
			}
			if outFile != "" {
				return os.WriteFile(outFile, []byte(out+"\n"), 0o600)
			}
			fmt.Fprintln(cmd.OutOrStdout(), out)
			return nil
		},
	}
	c.Flags().StringVar(&inFile, "in", "", "input recovery key file")
	c.Flags().BoolVar(&fromStdin, "stdin", false, "read input recovery key from stdin")
	c.Flags().StringVar(&passFile, "passphrase-file", "", "passphrase file if input is airkp1 protected")
	c.Flags().StringVar(&toFmt, "to", "bech32", "output format: bech32, mnemonic, or protected")
	c.Flags().StringVar(&protectPassFile, "protect-passphrase-file", "", "passphrase file for --to protected")
	c.Flags().StringVar(&outFile, "out", "", "optional 0600 output file path")
	return c
}
