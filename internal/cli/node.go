package cli

import (
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/spf13/cobra"
)

func (e *env) nodeCmd() *cobra.Command {
	hubStatus := &cobra.Command{Use: "status", Short: "show whether this control service is a hub", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.NodeHubStatusResult
			return e.call(api.OpNodeHubStatus, api.Empty{}, &r, func() {
				fmt.Fprintf(e.out, "mode %s  node_id %s  heartbeat %ds  offline %ds  ca %s\n", r.Mode, r.NodeID, r.HeartbeatSec, r.OfflineSec, r.CAFingerprint)
			})
		}}
	var hubListen string
	var hubHB, hubOff int
	hubEnable := e.yesFlag(&cobra.Command{Use: "enable", Short: "enable this control service as a hub (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return e.write(api.OpNodeHubEnable, api.NodeHubEnableParams{Listen: hubListen, HeartbeatSec: hubHB, OfflineSec: hubOff}, "enable multi-node hub?")
		}})
	hubEnable.Flags().StringVar(&hubListen, "listen", "", "node session listen address (host:port)")
	hubEnable.Flags().IntVar(&hubHB, "heartbeat", 0, "heartbeat seconds")
	hubEnable.Flags().IntVar(&hubOff, "offline", 0, "offline after seconds")
	hubDisable := e.yesFlag(&cobra.Command{Use: "disable", Short: "disable hub mode (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return e.write(api.OpNodeHubDisable, api.Empty{}, "disable multi-node hub?")
		}})
	hub := group("hub", "hub mode on this control service", hubStatus, hubEnable, hubDisable)

	var tokenKind, tokenLabel string
	var tokenExpires, tokenUses int
	tokenCreate := e.yesFlag(&cobra.Command{Use: "create", Short: "create a join token (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if err := e.confirm("create join token?"); err != nil {
				return err
			}
			var r api.NodeTokenCreateResult
			return e.call(api.OpNodeTokenCreate, api.NodeTokenCreateParams{Kind: tokenKind, Label: tokenLabel, ExpiresIn: tokenExpires, Uses: tokenUses}, &r, func() {
				fmt.Fprintf(e.out, "id %s\ntoken %s\nkind %s uses_left %d expires_at %d\n", r.ID, r.Token, r.Kind, r.UsesLeft, r.ExpiresAt)
			})
		}})
	tokenCreate.Flags().StringVar(&tokenKind, "kind", "once", "once|reusable")
	tokenCreate.Flags().StringVar(&tokenLabel, "label", "", "label")
	tokenCreate.Flags().IntVar(&tokenExpires, "expires-in", 0, "seconds until expiry (0=never)")
	tokenCreate.Flags().IntVar(&tokenUses, "uses", 0, "reusable uses (0=unlimited)")
	tokenList := &cobra.Command{Use: "list", Short: "list join tokens (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.NodeTokenListResult
			return e.call(api.OpNodeTokenList, api.Empty{}, &r, func() {
				for _, tok := range r.Tokens {
					fmt.Fprintf(e.out, "%s  %s  uses=%d  exp=%d  revoked=%d  %s\n", tok.ID, tok.Kind, tok.UsesLeft, tok.ExpiresAt, tok.RevokedAt, tok.Label)
				}
			})
		}}
	tokenRevoke := e.yesFlag(&cobra.Command{Use: "revoke ID", Short: "revoke a join token (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpNodeTokenRevoke, api.NodeTokenRevokeParams{ID: a[0]}, fmt.Sprintf("revoke token %s?", a[0]))
		}})
	token := group("token", "join tokens", tokenCreate, tokenList, tokenRevoke)

	var joinToken, joinName, joinPub string
	join := e.yesFlag(&cobra.Command{Use: "join", Short: "join this machine to a hub with a token", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if err := e.confirm("join hub?"); err != nil {
				return err
			}
			var r api.NodeJoinResult
			return e.call(api.OpNodeJoin, api.NodeJoinParams{Token: joinToken, Name: joinName, PublicKey: joinPub}, &r, func() {
				fmt.Fprintf(e.out, "node_id %s\n", r.NodeID)
			})
		}})
	join.Flags().StringVar(&joinToken, "token", "", "join token")
	join.Flags().StringVar(&joinName, "name", "", "node name")
	join.Flags().StringVar(&joinPub, "public-key", "", "ed25519 public key hex or PEM")

	var enrollHub, enrollToken, enrollName, enrollCAFP string
	enroll := e.yesFlag(&cobra.Command{Use: "enroll", Short: "enroll this machine to a remote hub (generates key, joins, saves session material)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if err := e.confirm("enroll with hub?"); err != nil {
				return err
			}
			var r api.NodeEnrollResult
			return e.call(api.OpNodeEnroll, api.NodeEnrollParams{HubEndpoint: enrollHub, CAFingerprint: enrollCAFP, Token: enrollToken, Name: enrollName}, &r, func() {
				fmt.Fprintf(e.out, "node_id %s  hub %s  heartbeat %ds\n", r.NodeID, r.HubEndpoint, r.HeartbeatSec)
			})
		}})
	enroll.Flags().StringVar(&enrollHub, "hub", "", "hub node-session address host:port")
	enroll.Flags().StringVar(&enrollCAFP, "ca-fingerprint", "", "platform CA fingerprint from hub status (required)")
	enroll.Flags().StringVar(&enrollToken, "token", "", "join token")
	enroll.Flags().StringVar(&enrollName, "name", "", "node name")
	leave := e.yesFlag(&cobra.Command{Use: "leave", Short: "remove a node from the hub directory (admin)", Args: cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			id := ""
			if len(a) == 1 {
				id = a[0]
			}
			return e.write(api.OpNodeLeave, api.NodeLeaveParams{ID: id}, "leave / remove node?")
		}})

	list := &cobra.Command{Use: "list", Short: "list managed nodes (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.NodeListResult
			return e.call(api.OpNodeList, api.Empty{}, &r, func() {
				for _, n := range r.Nodes {
					fmt.Fprintf(e.out, "%s  %s  %s  applied=%d pending=%d\n", n.ID, n.Name, n.Status, n.AppliedGen, n.PendingGen)
				}
			})
		}}
	show := &cobra.Command{Use: "show ID", Short: "show one node (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.NodeShowResult
			return e.call(api.OpNodeShow, api.NodeShowParams{ID: a[0]}, &r, func() {
				n := r.Node
				fmt.Fprintf(e.out, "%s  %s  %s  cert=%s\n", n.ID, n.Name, n.Status, n.CertFP)
				if r.InventoryJSON != "" {
					fmt.Fprintf(e.out, "%s\n", r.InventoryJSON)
				}
			})
		}}
	rename := e.yesFlag(&cobra.Command{Use: "rename ID NAME", Short: "rename a node (admin)", Args: cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpNodeRename, api.NodeRenameParams{ID: a[0], Name: a[1]}, fmt.Sprintf("rename node %s to %s?", a[0], a[1]))
		}})
	revoke := e.yesFlag(&cobra.Command{Use: "revoke ID", Short: "revoke a node (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpNodeRevoke, api.NodeRevokeParams{ID: a[0]}, fmt.Sprintf("revoke node %s?", a[0]))
		}})

	var labelKVs []string
	labelsSet := e.yesFlag(&cobra.Command{Use: "set ID", Short: "replace node labels (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			labels := map[string]string{}
			for _, kv := range labelKVs {
				i := strings.IndexByte(kv, '=')
				if i <= 0 {
					return fmt.Errorf("label must be key=value")
				}
				labels[kv[:i]] = kv[i+1:]
			}
			return e.write(api.OpNodeLabelsSet, api.NodeLabelsSetParams{ID: a[0], Labels: labels}, fmt.Sprintf("set labels on %s?", a[0]))
		}})
	labelsSet.Flags().StringArrayVar(&labelKVs, "label", nil, "key=value")
	labels := group("labels", "node labels", labelsSet)

	var desiredJSON string
	var desiredTTL int
	desiredSubmit := e.yesFlag(&cobra.Command{Use: "submit NODE", Short: "submit signed desired intents JSON (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpNodeDesiredSubmit, api.NodeDesiredSubmitParams{NodeID: a[0], IntentsJSON: desiredJSON, TTLSec: desiredTTL}, fmt.Sprintf("submit desired state to %s?", a[0]))
		}})
	desiredSubmit.Flags().StringVar(&desiredJSON, "intents", "[]", "intents JSON")
	desiredSubmit.Flags().IntVar(&desiredTTL, "ttl", 3600, "seconds")
	desired := group("desired", "signed desired state", desiredSubmit)

	var syncSource, syncConflict string
	var syncTargets, syncObjects []string
	syncCreate := e.yesFlag(&cobra.Command{Use: "create", Short: "create a portable-object sync job (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			objs := []api.NodeSyncObjectRef{}
			for _, o := range syncObjects {
				i := strings.IndexByte(o, '/')
				if i <= 0 {
					return fmt.Errorf("object must be kind/name")
				}
				objs = append(objs, api.NodeSyncObjectRef{Kind: o[:i], Name: o[i+1:]})
			}
			return e.write(api.OpNodeSyncCreate, api.NodeSyncCreateParams{SourceNodeID: syncSource, Targets: syncTargets, Objects: objs, Conflict: syncConflict}, "create sync job?")
		}})
	syncCreate.Flags().StringVar(&syncSource, "source", "", "source node id (empty=hub)")
	syncCreate.Flags().StringArrayVar(&syncTargets, "target", nil, "target node id")
	syncCreate.Flags().StringArrayVar(&syncObjects, "object", nil, "kind/name")
	syncCreate.Flags().StringVar(&syncConflict, "conflict", "reject", "reject|source_wins")
	syncList := &cobra.Command{Use: "list", Short: "list sync jobs (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.NodeSyncListResult
			return e.call(api.OpNodeSyncList, api.Empty{}, &r, func() {
				for _, j := range r.Jobs {
					fmt.Fprintf(e.out, "%s  %s  %s\n", j.ID, j.Phase, j.PayloadSHA256)
				}
			})
		}}
	syncShow := &cobra.Command{Use: "show ID", Short: "show a sync job (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.NodeSyncJob
			return e.call(api.OpNodeSyncShow, api.NodeSyncShowParams{ID: a[0]}, &r, func() {
				fmt.Fprintf(e.out, "%s  %s  err=%s\n", r.ID, r.Phase, r.Error)
			})
		}}
	syncCancel := e.yesFlag(&cobra.Command{Use: "cancel ID", Short: "cancel a sync job (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpNodeSyncCancel, api.NodeSyncCancelParams{ID: a[0]}, fmt.Sprintf("cancel sync %s?", a[0]))
		}})
	sync := group("sync", "portable object sync", syncCreate, syncList, syncShow, syncCancel)

	var restoreSource, restoreTarget, restoreService, restoreArchive, restoreHash string
	restoreCreate := e.yesFlag(&cobra.Command{Use: "create", Short: "create a cross-node restore job (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return e.write(api.OpNodeRestoreCreate, api.NodeRestoreCreateParams{SourceNodeID: restoreSource, TargetNodeID: restoreTarget, ServiceName: restoreService, Archive: restoreArchive, ContentSHA256: restoreHash}, "create restore job?")
		}})
	restoreCreate.Flags().StringVar(&restoreSource, "source", "", "source node id")
	restoreCreate.Flags().StringVar(&restoreTarget, "target", "", "target node id")
	restoreCreate.Flags().StringVar(&restoreService, "service", "", "service name")
	restoreCreate.Flags().StringVar(&restoreArchive, "archive", "", "archive name")
	restoreCreate.Flags().StringVar(&restoreHash, "sha256", "", "content sha256 hex")
	restoreList := &cobra.Command{Use: "list", Short: "list restore jobs (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.NodeRestoreListResult
			return e.call(api.OpNodeRestoreList, api.Empty{}, &r, func() {
				for _, j := range r.Jobs {
					fmt.Fprintf(e.out, "%s  %s  %s -> %s  %s\n", j.ID, j.Phase, j.SourceNodeID, j.TargetNodeID, j.ServiceName)
				}
			})
		}}
	restoreShow := &cobra.Command{Use: "show ID", Short: "show a restore job (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.NodeRestoreJob
			return e.call(api.OpNodeRestoreShow, api.NodeRestoreShowParams{ID: a[0]}, &r, func() {
				fmt.Fprintf(e.out, "%s  %s  err=%s\n", r.ID, r.Phase, r.Error)
			})
		}}
	restoreCancel := e.yesFlag(&cobra.Command{Use: "cancel ID", Short: "cancel a restore job (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpNodeRestoreCancel, api.NodeRestoreCancelParams{ID: a[0]}, fmt.Sprintf("cancel restore %s?", a[0]))
		}})
	restore := group("restore", "cross-node service restore", restoreCreate, restoreList, restoreShow, restoreCancel)

	telLatest := &cobra.Command{Use: "latest", Short: "show latest host telemetry for all reporting nodes", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r []api.NodeTelemetrySample
			return e.call(api.OpNodeTelemetryLatest, api.Empty{}, &r, func() {
				var rows [][]string
				for _, s := range r {
					rows = append(rows, []string{
						s.NodeID,
						fmt.Sprintf("%.1f%%", s.CPUPercent),
						fmt.Sprintf("%d/%d", s.MemUsedBytes, s.MemTotalBytes),
						fmt.Sprintf("%.0f/%.0f", s.NetRxBytesPerSec, s.NetTxBytesPerSec),
					})
				}
				e.table("NODE\tCPU\tMEM\tNET_RX_TX_BPS", rows)
			})
		}}
	var telSince int64
	telSeries := &cobra.Command{Use: "series NODE", Short: "show recent telemetry series for a node", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r []api.NodeTelemetrySample
			return e.call(api.OpNodeTelemetrySeries, api.NodeTelemetrySeriesParams{NodeID: a[0], Since: telSince}, &r, func() {
				var rows [][]string
				for _, s := range r {
					rows = append(rows, []string{
						fmt.Sprint(s.TimestampUnix),
						fmt.Sprintf("%.1f%%", s.CPUPercent),
						fmt.Sprintf("%d", s.MemUsedBytes),
						fmt.Sprintf("%.0f/%.0f", s.NetRxBytesPerSec, s.NetTxBytesPerSec),
					})
				}
				e.table("TS\tCPU\tMEM_USED\tNET_RX_TX_BPS", rows)
			})
		}}
	telSeries.Flags().Int64Var(&telSince, "since", 0, "unix timestamp lower bound")
	var telMonth string
	telTraffic := &cobra.Command{Use: "traffic", Short: "show monthly cumulative network traffic per node", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r []api.NodeTrafficMonthly
			return e.call(api.OpNodeTelemetryTraffic, api.NodeTelemetryTrafficParams{Month: telMonth}, &r, func() {
				var rows [][]string
				for _, t := range r {
					rows = append(rows, []string{t.NodeID, t.Month, fmt.Sprint(t.RxBytes), fmt.Sprint(t.TxBytes)})
				}
				e.table("NODE\tMONTH\tRX_BYTES\tTX_BYTES", rows)
			})
		}}
	telTraffic.Flags().StringVar(&telMonth, "month", "", "YYYY-MM month (default current UTC month)")
	telemetry := group("telemetry", "real-time host telemetry and monthly traffic", telLatest, telSeries, telTraffic)

	return group("node", "multi-node hub directory, join tokens, desired state, sync and restore",
		hub, token, join, enroll, leave, list, show, rename, revoke, labels, desired, sync, restore, telemetry)
}
