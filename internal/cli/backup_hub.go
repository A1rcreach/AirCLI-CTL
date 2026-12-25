package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/atomicfs"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/spf13/cobra"
)

func (e *env) backupCmd() *cobra.Command {
	status := &cobra.Command{
		Use:   "status",
		Short: "show backup activation, health, and summary counts",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.BackupStatusResult
			return e.call(api.OpBackupStatus, api.Empty{}, &r, func() {
				health := "-"
				if r.Health != nil {
					health = *r.Health
				}
				fmt.Fprintf(e.out, "activation=%s health=%s enabled_policies=%d snapshots=%d verified=%d recovery_key=%v\n",
					r.Activation, health, r.EnabledPolicies, r.TotalSnapshots, r.VerifiedSnapshots, r.RecoveryKeyActive)
			})
		},
	}

	return group("backup", "declarative encrypted backups and Hub disaster recovery",
		status,
		e.backupTargetCmd(),
		e.backupRecoveryKeyCmd(),
		e.backupPolicyCmd(),
		e.backupRunCmd(),
		e.backupSnapshotCmd(),
	)
}

func (e *env) backupTargetCmd() *cobra.Command {
	list := &cobra.Command{
		Use:   "list",
		Short: "list backup storage targets",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.BackupTargetListResult
			return e.call(api.OpBackupTargetList, api.Empty{}, &r, func() {
				for _, t := range r.Targets {
					fmt.Fprintf(e.out, "%s	%s	%s	enabled=%v	probe=%s\n", t.ID, t.Name, t.Kind, t.Enabled, t.ProbeState)
				}
			})
		},
	}
	show := &cobra.Command{
		Use:   "show ID",
		Short: "show one backup target",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.BackupTargetInfo
			return e.call(api.OpBackupTargetShow, api.BackupIDParams{ID: a[0]}, &r, nil)
		},
	}
	var createFile string
	create := &cobra.Command{
		Use:   "create",
		Short: "create a backup target from a JSON file",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			raw, err := os.ReadFile(createFile)
			if err != nil {
				return err
			}
			var p api.BackupTargetCreateParams
			if err := jsonstrict.Decode(raw, &p); err != nil {
				return err
			}
			var r api.BackupTargetInfo
			if err := e.confirm("cli.confirm.backup.target.create", map[string]string{"name": p.Name}); err != nil {
				return err
			}
			return e.call(api.OpBackupTargetCreate, p, &r, nil)
		},
	}
	create.Flags().StringVar(&createFile, "file", "", "JSON file describing the backup target")
	_ = create.MarkFlagRequired("file")

	var updateFile string
	update := &cobra.Command{
		Use:   "update ID",
		Short: "update a backup target from a JSON file",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			raw, err := os.ReadFile(updateFile)
			if err != nil {
				return err
			}
			var p api.BackupTargetUpdateParams
			if err := jsonstrict.Decode(raw, &p); err != nil {
				return err
			}
			p.ID = a[0]
			var r api.BackupTargetInfo
			if err := e.confirm("cli.confirm.backup.target.update", map[string]string{"id": a[0]}); err != nil {
				return err
			}
			return e.call(api.OpBackupTargetUpdate, p, &r, nil)
		},
	}
	update.Flags().StringVar(&updateFile, "file", "", "JSON file describing the target update")
	_ = update.MarkFlagRequired("file")

	del := e.yesFlag(&cobra.Command{
		Use:   "delete ID",
		Short: "delete a backup target",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.OpResult
			if err := e.confirm("cli.confirm.backup.target.delete", map[string]string{"id": a[0]}); err != nil {
				return err
			}
			return e.call(api.OpBackupTargetDelete, api.BackupIDParams{ID: a[0]}, &r, nil)
		},
	})
	probe := &cobra.Command{
		Use:   "probe ID",
		Short: "synchronously probe target connectivity and conditional-create support",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.BackupTargetProbeResult
			if err := e.confirm("cli.confirm.backup.target.probe", map[string]string{"id": a[0]}); err != nil {
				return err
			}
			return e.call(api.OpBackupTargetProbe, api.BackupIDParams{ID: a[0]}, &r, nil)
		},
	}
	return group("target", "manage backup storage targets", list, show, create, update, del, probe)
}

func (e *env) backupRecoveryKeyCmd() *cobra.Command {
	status := &cobra.Command{
		Use:   "status",
		Short: "show active and retired recovery public keys",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.BackupRecoveryKeyStatusResult
			return e.call(api.OpBackupRecoveryKeyStatus, api.Empty{}, &r, nil)
		},
	}
	var initFormat, initOut string
	initCmd := &cobra.Command{
		Use:   "init",
		Short: "initiate a one-time offline recovery key ceremony",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.BackupRecoveryKeyInitResult
			if err := e.confirm("cli.confirm.backup.recovery_key.init", nil); err != nil {
				return err
			}
			if initOut == "" {
				return e.call(api.OpBackupRecoveryKeyInit, api.BackupRecoveryKeyInitParams{Format: initFormat}, &r, func() {
					fmt.Fprintf(e.out, "pending_id=%s fingerprint=%s\n%s\n", r.PendingID, r.Fingerprint, r.Carrier)
				})
			}
			type initOutcome struct {
				raw json.RawMessage
				res api.BackupRecoveryKeyInitResult
			}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			out, err := (atomicfs.Ceremony[*atomicfs.FileSlot, initOutcome]{
				Stage: func(c context.Context) (*atomicfs.FileSlot, error) {
					if err := c.Err(); err != nil {
						return nil, err
					}
					return atomicfs.ReserveSlot(initOut, 0o600)
				},
				Commit: func(c context.Context, slot *atomicfs.FileSlot) (initOutcome, error) {
					defer func() { _ = slot.Abort() }()
					if err := c.Err(); err != nil {
						return initOutcome{}, err
					}
					raw, err := e.fetch(api.OpBackupRecoveryKeyInit, api.BackupRecoveryKeyInitParams{Format: initFormat}, &r)
					if err != nil {
						return initOutcome{}, err
					}
					if r.Carrier != "" {
						if err := slot.Commit([]byte(r.Carrier + "\n")); err != nil {
							return initOutcome{}, fmt.Errorf("remote recovery key init succeeded (pending_id=%s fingerprint=%s), but writing carrier file %s failed: %w", r.PendingID, r.Fingerprint, initOut, err)
						}
					}
					return initOutcome{raw: raw, res: r}, nil
				},
				Compensate: func(_ context.Context, slot *atomicfs.FileSlot, _ error) error {
					return slot.Abort()
				},
			}).Run(ctx)
			if err != nil {
				return err
			}
			if e.json {
				return e.printJSON(out.raw)
			}
			if out.res.Carrier != "" {
				fmt.Fprintf(e.out, "pending_id=%s fingerprint=%s carrier_file=%s\n", out.res.PendingID, out.res.Fingerprint, initOut)
				return nil
			}
			fmt.Fprintf(e.out, "pending_id=%s fingerprint=%s\n", out.res.PendingID, out.res.Fingerprint)
			return nil
		},
	}
	initCmd.Flags().StringVar(&initFormat, "format", "bech32", "carrier format: bech32 or mnemonic")
	initCmd.Flags().StringVar(&initOut, "out", "", "optional 0600 file path for the one-time carrier")

	var pendingID, code string
	confirm := &cobra.Command{
		Use:   "confirm",
		Short: "confirm and persist a pending recovery public key",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.BackupRecoveryKeyInfo
			if err := e.confirm("cli.confirm.backup.recovery_key.confirm", map[string]string{"id": pendingID}); err != nil {
				return err
			}
			return e.call(api.OpBackupRecoveryKeyConfirm, api.BackupRecoveryKeyConfirmParams{PendingID: pendingID, Code: code}, &r, nil)
		},
	}
	confirm.Flags().StringVar(&pendingID, "pending-id", "", "pending ceremony ID from init/rotate")
	confirm.Flags().StringVar(&code, "code", "", "confirmation code (last 8 hex characters of fingerprint)")
	_ = confirm.MarkFlagRequired("pending-id")
	_ = confirm.MarkFlagRequired("code")

	var rotFormat string
	rotate := &cobra.Command{
		Use:   "rotate",
		Short: "rotate the active recovery key (retires previous public key on confirm)",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.BackupRecoveryKeyInitResult
			if err := e.confirm("cli.confirm.backup.recovery_key.rotate", nil); err != nil {
				return err
			}
			return e.call(api.OpBackupRecoveryKeyRotate, api.BackupRecoveryKeyInitParams{Format: rotFormat}, &r, nil)
		},
	}
	rotate.Flags().StringVar(&rotFormat, "format", "bech32", "carrier format: bech32 or mnemonic")

	return group("recovery-key", "manage offline X25519 recovery keys", status, initCmd, confirm, rotate)
}

func (e *env) backupPolicyCmd() *cobra.Command {
	list := &cobra.Command{
		Use:   "list",
		Short: "list backup policies",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.BackupPolicyListResult
			return e.call(api.OpBackupPolicyList, api.Empty{}, &r, nil)
		},
	}
	show := &cobra.Command{
		Use:   "show ID",
		Short: "show one backup policy",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.BackupPolicyInfo
			return e.call(api.OpBackupPolicyShow, api.BackupIDParams{ID: a[0]}, &r, nil)
		},
	}
	var createFile string
	create := &cobra.Command{
		Use:   "create",
		Short: "create a backup policy from a JSON file",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			raw, err := os.ReadFile(createFile)
			if err != nil {
				return err
			}
			var p api.BackupPolicyCreateParams
			if err := jsonstrict.Decode(raw, &p); err != nil {
				return err
			}
			var r api.BackupPolicyInfo
			if err := e.confirm("cli.confirm.backup.policy.create", map[string]string{"name": p.Name}); err != nil {
				return err
			}
			return e.call(api.OpBackupPolicyCreate, p, &r, nil)
		},
	}
	create.Flags().StringVar(&createFile, "file", "", "JSON file describing the backup policy")
	_ = create.MarkFlagRequired("file")

	var updateFile string
	update := &cobra.Command{
		Use:   "update ID",
		Short: "update a backup policy from a JSON file",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			raw, err := os.ReadFile(updateFile)
			if err != nil {
				return err
			}
			var p api.BackupPolicyUpdateParams
			if err := jsonstrict.Decode(raw, &p); err != nil {
				return err
			}
			p.ID = a[0]
			var r api.BackupPolicyInfo
			if err := e.confirm("cli.confirm.backup.policy.update", map[string]string{"id": a[0]}); err != nil {
				return err
			}
			return e.call(api.OpBackupPolicyUpdate, p, &r, nil)
		},
	}
	update.Flags().StringVar(&updateFile, "file", "", "JSON file describing the policy update")
	_ = update.MarkFlagRequired("file")

	enable := &cobra.Command{
		Use:   "enable ID",
		Short: "enable a backup policy",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.BackupPolicyInfo
			if err := e.confirm("cli.confirm.backup.policy.enable", map[string]string{"id": a[0]}); err != nil {
				return err
			}
			return e.call(api.OpBackupPolicyEnable, api.BackupIDParams{ID: a[0]}, &r, nil)
		},
	}
	disable := &cobra.Command{
		Use:   "disable ID",
		Short: "disable a backup policy",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.BackupPolicyInfo
			if err := e.confirm("cli.confirm.backup.policy.disable", map[string]string{"id": a[0]}); err != nil {
				return err
			}
			return e.call(api.OpBackupPolicyDisable, api.BackupIDParams{ID: a[0]}, &r, nil)
		},
	}
	del := e.yesFlag(&cobra.Command{
		Use:   "delete ID",
		Short: "delete a backup policy",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.OpResult
			if err := e.confirm("cli.confirm.backup.policy.delete", map[string]string{"id": a[0]}); err != nil {
				return err
			}
			return e.call(api.OpBackupPolicyDelete, api.BackupIDParams{ID: a[0]}, &r, nil)
		},
	})
	preview := &cobra.Command{
		Use:   "preview ID",
		Short: "preview next 5 scheduled runs and retention simulation",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.BackupPolicyPreviewResult
			return e.call(api.OpBackupPolicyPreview, api.BackupIDParams{ID: a[0]}, &r, nil)
		},
	}
	return group("policy", "manage declarative backup policies", list, show, create, update, enable, disable, del, preview)
}

func (e *env) backupRunCmd() *cobra.Command {
	start := &cobra.Command{
		Use:   "start POLICY",
		Short: "manually trigger a backup policy run",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.BackupRunInfo
			if err := e.confirm("cli.confirm.backup.run.start", map[string]string{"id": a[0]}); err != nil {
				return err
			}
			return e.call(api.OpBackupRunStart, api.BackupRunStartParams{PolicyID: a[0]}, &r, nil)
		},
	}
	cancel := &cobra.Command{
		Use:   "cancel RUN",
		Short: "cancel an active backup run",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.OpResult
			if err := e.confirm("cli.confirm.backup.run.cancel", map[string]string{"id": a[0]}); err != nil {
				return err
			}
			return e.call(api.OpBackupRunCancel, api.BackupIDParams{ID: a[0]}, &r, nil)
		},
	}
	var policyID string
	var limit int
	list := &cobra.Command{
		Use:   "list",
		Short: "list backup runs",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.BackupRunListResult
			return e.call(api.OpBackupRunList, api.BackupRunListParams{PolicyID: policyID, Limit: limit}, &r, nil)
		},
	}
	list.Flags().StringVar(&policyID, "policy", "", "filter by policy ID")
	list.Flags().IntVar(&limit, "limit", 50, "maximum runs to return")

	show := &cobra.Command{
		Use:   "show RUN",
		Short: "show one backup run",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.BackupRunInfo
			return e.call(api.OpBackupRunShow, api.BackupIDParams{ID: a[0]}, &r, nil)
		},
	}
	return group("run", "start, cancel, and inspect backup runs", start, cancel, list, show)
}

func (e *env) backupSnapshotCmd() *cobra.Command {
	var policyID string
	var includeDeleted bool
	list := &cobra.Command{
		Use:   "list",
		Short: "list backup snapshots",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.BackupSnapshotListResult
			return e.call(api.OpBackupSnapshotList, api.BackupSnapshotListParams{PolicyID: policyID, IncludeDeleted: includeDeleted}, &r, nil)
		},
	}
	list.Flags().StringVar(&policyID, "policy", "", "filter by policy ID")
	list.Flags().BoolVar(&includeDeleted, "include-deleted", false, "include deleted tombstoned snapshots")

	show := &cobra.Command{
		Use:   "show ID",
		Short: "show one backup snapshot",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.BackupSnapshotInfo
			return e.call(api.OpBackupSnapshotShow, api.BackupIDParams{ID: a[0]}, &r, nil)
		},
	}
	verify := &cobra.Command{
		Use:   "verify ID",
		Short: "run Hub-side ciphertext integrity verification on a snapshot",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.BackupSnapshotInfo
			if err := e.confirm("cli.confirm.backup.snapshot.verify", map[string]string{"id": a[0]}); err != nil {
				return err
			}
			return e.call(api.OpBackupSnapshotVerify, api.BackupIDParams{ID: a[0]}, &r, nil)
		},
	}
	pin := &cobra.Command{
		Use:   "pin ID",
		Short: "pin a snapshot against retention deletion",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.BackupSnapshotInfo
			if err := e.confirm("cli.confirm.backup.snapshot.pin", map[string]string{"id": a[0]}); err != nil {
				return err
			}
			return e.call(api.OpBackupSnapshotPin, api.BackupIDParams{ID: a[0]}, &r, nil)
		},
	}
	unpin := &cobra.Command{
		Use:   "unpin ID",
		Short: "unpin a snapshot",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.BackupSnapshotInfo
			if err := e.confirm("cli.confirm.backup.snapshot.unpin", map[string]string{"id": a[0]}); err != nil {
				return err
			}
			return e.call(api.OpBackupSnapshotUnpin, api.BackupIDParams{ID: a[0]}, &r, nil)
		},
	}
	del := e.yesFlag(&cobra.Command{
		Use:   "delete ID",
		Short: "delete a backup snapshot (writes tombstone)",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.OpResult
			if err := e.confirm("cli.confirm.backup.snapshot.delete", map[string]string{"id": a[0]}); err != nil {
				return err
			}
			return e.call(api.OpBackupSnapshotDelete, api.BackupIDParams{ID: a[0]}, &r, nil)
		},
	})
	var drillPassed bool
	var drillDetail string
	drillReport := &cobra.Command{
		Use:   "report ID",
		Short: "record an offline recovery drill result for a snapshot",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.BackupSnapshotInfo
			if err := e.confirm("cli.confirm.backup.snapshot.drill.report", map[string]string{"id": a[0]}); err != nil {
				return err
			}
			return e.call(api.OpBackupSnapshotDrillReport, api.BackupSnapshotDrillReportParams{ID: a[0], Passed: drillPassed, Detail: drillDetail}, &r, nil)
		},
	}
	drillReport.Flags().BoolVar(&drillPassed, "passed", true, "whether the recovery drill passed")
	drillReport.Flags().StringVar(&drillDetail, "detail", "", "optional drill report detail")
	return group("snapshot", "inspect, verify, pin, and delete snapshots", list, show, verify, pin, unpin, del, group("drill", "record offline recovery drill results", drillReport))
}
