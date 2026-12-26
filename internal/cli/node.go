package cli

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/spf13/cobra"
)

func (e *env) nodeCmd() *cobra.Command {
	hubStatus := &cobra.Command{Use: "status", Short: "show whether this control service is a hub", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.NodeHubStatusResult
			return e.call(api.OpNodeHubStatus, api.Empty{}, &r, func() {
				e.say("cli.status.node.hub", map[string]string{"mode": r.Mode, "id": r.NodeID, "heartbeat": strconv.Itoa(r.HeartbeatSec), "offline": strconv.Itoa(r.OfflineSec), "ca": r.CAFingerprint})
			})
		}}
	var hubListen string
	var hubHB, hubOff int
	hubEnable := e.yesFlag(&cobra.Command{Use: "enable", Short: "enable this control service as a hub (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return e.write(api.OpNodeHubEnable, api.NodeHubEnableParams{Listen: hubListen, HeartbeatSec: hubHB, OfflineSec: hubOff}, "cli.confirm.node.hub.enable", nil)
		}})
	hubEnable.Flags().StringVar(&hubListen, "listen", "", "node session listen address (host:port)")
	hubEnable.Flags().IntVar(&hubHB, "heartbeat", 0, "heartbeat seconds")
	hubEnable.Flags().IntVar(&hubOff, "offline", 0, "offline after seconds")
	hubDisable := e.yesFlag(&cobra.Command{Use: "disable", Short: "disable hub mode (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return e.write(api.OpNodeHubDisable, api.Empty{}, "cli.confirm.node.hub.disable", nil)
		}})
	hub := group("hub", "hub mode on this control service", hubStatus, hubEnable, hubDisable)

	var tokenKind, tokenLabel string
	var tokenExpires, tokenUses int
	tokenCreate := e.yesFlag(&cobra.Command{Use: "create", Short: "create a join token (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if err := e.confirm("cli.confirm.node.token.create", nil); err != nil {
				return err
			}
			var r api.NodeTokenCreateResult
			return e.call(api.OpNodeTokenCreate, api.NodeTokenCreateParams{Kind: tokenKind, Label: tokenLabel, ExpiresIn: tokenExpires, Uses: tokenUses}, &r, func() {
				e.say("cli.status.node.token", map[string]string{"id": r.ID, "token": r.Token, "kind": r.Kind, "uses": strconv.Itoa(r.UsesLeft), "expires": strconv.FormatInt(r.ExpiresAt, 10)})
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
					e.say("cli.status.node.token.line", map[string]string{"id": tok.ID, "kind": tok.Kind, "uses": strconv.Itoa(tok.UsesLeft), "expires": strconv.FormatInt(tok.ExpiresAt, 10), "revoked": strconv.FormatInt(tok.RevokedAt, 10), "label": tok.Label})
				}
			})
		}}
	tokenRevoke := e.yesFlag(&cobra.Command{Use: "revoke ID", Short: "revoke a join token (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpNodeTokenRevoke, api.NodeTokenRevokeParams{ID: a[0]}, "cli.confirm.node.token.revoke", map[string]string{"id": a[0]})
		}})
	token := group("token", "join tokens", tokenCreate, tokenList, tokenRevoke)

	var joinToken, joinName, joinPub string
	join := e.yesFlag(&cobra.Command{Use: "join", Short: "join this machine to a hub with a token", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if err := e.confirm("cli.confirm.node.join", nil); err != nil {
				return err
			}
			var r api.NodeJoinResult
			return e.call(api.OpNodeJoin, api.NodeJoinParams{Token: joinToken, Name: joinName, PublicKey: joinPub}, &r, func() {
				e.say("cli.status.node.id", map[string]string{"id": r.NodeID})
			})
		}})
	join.Flags().StringVar(&joinToken, "token", "", "join token")
	join.Flags().StringVar(&joinName, "name", "", "node name")
	join.Flags().StringVar(&joinPub, "public-key", "", "ed25519 public key hex or PEM")

	var enrollHub, enrollToken, enrollName, enrollCAFP string
	enroll := e.yesFlag(&cobra.Command{Use: "enroll", Short: "enroll this machine to a remote hub (generates key, joins, saves session material)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if err := e.confirm("cli.confirm.node.enroll", nil); err != nil {
				return err
			}
			var r api.NodeEnrollResult
			return e.call(api.OpNodeEnroll, api.NodeEnrollParams{HubEndpoint: enrollHub, CAFingerprint: enrollCAFP, Token: enrollToken, Name: enrollName}, &r, func() {
				e.say("cli.status.node.enroll", map[string]string{"id": r.NodeID, "hub": r.HubEndpoint, "heartbeat": strconv.Itoa(r.HeartbeatSec)})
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
			return e.write(api.OpNodeLeave, api.NodeLeaveParams{ID: id}, "cli.confirm.node.leave", nil)
		}})

	list := &cobra.Command{Use: "list", Short: "list managed nodes (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.NodeListResult
			return e.call(api.OpNodeList, api.Empty{}, &r, func() {
				for _, n := range r.Nodes {
					e.say("cli.status.node.line", map[string]string{"id": n.ID, "name": n.Name, "status": n.Status, "applied": strconv.FormatInt(n.AppliedGen, 10), "pending": strconv.FormatInt(n.PendingGen, 10)})
				}
			})
		}}
	show := &cobra.Command{Use: "show ID", Short: "show one node (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.NodeShowResult
			return e.call(api.OpNodeShow, api.NodeShowParams{ID: a[0]}, &r, func() {
				n := r.Node
				e.say("cli.status.node.show", map[string]string{"id": n.ID, "name": n.Name, "status": n.Status, "cert": n.CertFP})
				if r.InventoryJSON != "" {
					fmt.Fprintf(e.out, "%s\n", r.InventoryJSON)
				}
			})
		}}
	rename := e.yesFlag(&cobra.Command{Use: "rename ID NAME", Short: "rename a node (admin)", Args: cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpNodeRename, api.NodeRenameParams{ID: a[0], Name: a[1]}, "cli.confirm.node.rename", map[string]string{"id": a[0], "name": a[1]})
		}})
	revoke := e.yesFlag(&cobra.Command{Use: "revoke ID", Short: "revoke a node (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpNodeRevoke, api.NodeRevokeParams{ID: a[0]}, "cli.confirm.node.revoke", map[string]string{"id": a[0]})
		}})

	var labelKVs []string
	labelsSet := e.yesFlag(&cobra.Command{Use: "set ID", Short: "replace node labels (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			labels := map[string]string{}
			for _, kv := range labelKVs {
				i := strings.IndexByte(kv, '=')
				if i <= 0 {
					return usagek("cli.usage.label", nil)
				}
				labels[kv[:i]] = kv[i+1:]
			}
			return e.write(api.OpNodeLabelsSet, api.NodeLabelsSetParams{ID: a[0], Labels: labels}, "cli.confirm.node.labels", map[string]string{"id": a[0]})
		}})
	labelsSet.Flags().StringArrayVar(&labelKVs, "label", nil, "key=value")
	labels := group("labels", "node labels", labelsSet)

	var desiredJSON string
	var desiredTTL int
	desiredSubmit := e.yesFlag(&cobra.Command{Use: "submit NODE", Short: "submit signed desired intents JSON (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpNodeDesiredSubmit, api.NodeDesiredSubmitParams{NodeID: a[0], IntentsJSON: desiredJSON, TTLSec: desiredTTL}, "cli.confirm.node.desired", map[string]string{"id": a[0]})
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
					return usagek("cli.usage.object", nil)
				}
				objs = append(objs, api.NodeSyncObjectRef{Kind: o[:i], Name: o[i+1:]})
			}
			return e.write(api.OpNodeSyncCreate, api.NodeSyncCreateParams{SourceNodeID: syncSource, Targets: syncTargets, Objects: objs, Conflict: syncConflict}, "cli.confirm.node.sync.create", nil)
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
					e.say("cli.status.node.job", map[string]string{"id": j.ID, "phase": j.Phase, "digest": j.PayloadSHA256})
				}
			})
		}}
	syncShow := &cobra.Command{Use: "show ID", Short: "show a sync job (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.NodeSyncJob
			return e.call(api.OpNodeSyncShow, api.NodeSyncShowParams{ID: a[0]}, &r, func() {
				e.say("cli.status.node.job.err", map[string]string{"id": r.ID, "phase": r.Phase, "error": r.Error})
			})
		}}
	syncCancel := e.yesFlag(&cobra.Command{Use: "cancel ID", Short: "cancel a sync job (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpNodeSyncCancel, api.NodeSyncCancelParams{ID: a[0]}, "cli.confirm.node.sync.cancel", map[string]string{"id": a[0]})
		}})
	sync := group("sync", "portable object sync", syncCreate, syncList, syncShow, syncCancel)

	var restoreSource, restoreTarget, restoreService, restoreArchive, restoreHash string
	restoreCreate := e.yesFlag(&cobra.Command{Use: "create", Short: "create a cross-node restore job (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return e.write(api.OpNodeRestoreCreate, api.NodeRestoreCreateParams{SourceNodeID: restoreSource, TargetNodeID: restoreTarget, ServiceName: restoreService, Archive: restoreArchive, ContentSHA256: restoreHash}, "cli.confirm.node.restore.create", nil)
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
					e.say("cli.status.node.restore", map[string]string{"id": j.ID, "phase": j.Phase, "source": j.SourceNodeID, "target": j.TargetNodeID, "service": j.ServiceName})
				}
			})
		}}
	restoreShow := &cobra.Command{Use: "show ID", Short: "show a restore job (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.NodeRestoreJob
			return e.call(api.OpNodeRestoreShow, api.NodeRestoreShowParams{ID: a[0]}, &r, func() {
				e.say("cli.status.node.job.err", map[string]string{"id": r.ID, "phase": r.Phase, "error": r.Error})
			})
		}}
	restoreCancel := e.yesFlag(&cobra.Command{Use: "cancel ID", Short: "cancel a restore job (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpNodeRestoreCancel, api.NodeRestoreCancelParams{ID: a[0]}, "cli.confirm.node.restore.cancel", map[string]string{"id": a[0]})
		}})
	restore := group("restore", "cross-node service restore", restoreCreate, restoreList, restoreShow, restoreCancel)

	fmtPct := func(p *float64) string {
		if p == nil {
			return "—"
		}
		return fmt.Sprintf("%.1f%%", *p)
	}
	fmtU64Pair := func(a, b *uint64) string {
		if a == nil || b == nil {
			return "—"
		}
		return fmt.Sprintf("%d/%d", *a, *b)
	}
	fmtU64 := func(p *uint64) string {
		if p == nil {
			return "—"
		}
		return fmt.Sprint(*p)
	}
	fmtRatePair := func(a, b *float64) string {
		if a == nil || b == nil {
			return "—"
		}
		return fmt.Sprintf("%.0f/%.0f", *a, *b)
	}
	telLatest := &cobra.Command{Use: "latest", Short: "show latest host telemetry for all reporting nodes", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r []api.NodeTelemetrySnapshot
			return e.call(api.OpNodeTelemetryLatest, api.Empty{}, &r, func() {
				var rows [][]string
				for _, s := range r {
					rows = append(rows, []string{
						s.NodeID,
						fmtPct(s.CPUPercent),
						fmtU64Pair(s.MemUsedBytes, s.MemTotalBytes),
						fmtRatePair(s.NetRxBytesPerSec, s.NetTxBytesPerSec),
					})
				}
				e.table("cli.table.node.telemetry", rows)
			})
		}}
	var telSince int64
	telSeries := &cobra.Command{Use: "series NODE", Short: "show recent telemetry series for a node", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.NodeTelemetrySeriesResult
			return e.call(api.OpNodeTelemetrySeries, api.NodeTelemetrySeriesParams{NodeID: a[0], Since: telSince}, &r, func() {
				var rows [][]string
				for _, s := range r.Points {
					rows = append(rows, []string{
						fmt.Sprint(s.TimestampUnix),
						fmtPct(s.CPUAvg),
						fmtU64(s.MemUsedAvg),
						fmtRatePair(s.NetRxBpsAvg, s.NetTxBpsAvg),
					})
				}
				e.table("cli.table.node.telemetry.history", rows)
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
				e.table("cli.table.node.traffic", rows)
			})
		}}
	telTraffic.Flags().StringVar(&telMonth, "month", "", "YYYY-MM month (default current UTC month)")
	var topLimit int
	telTop := &cobra.Command{Use: "top NODE", Short: "show on-demand Top N processes by CPU and memory for a node", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.NodeTelemetryTopResult
			return e.call(api.OpNodeTelemetryTop, api.NodeTelemetryTopParams{NodeID: a[0], Limit: topLimit}, &r, func() {
				var rows [][]string
				for _, p := range r.ByCPU {
					rows = append(rows, []string{"cpu", strconv.Itoa(p.PID), p.Comm, p.State, fmt.Sprintf("%.1f%%", p.CPUPct), fmt.Sprint(p.RSSBytes), p.ServiceName})
				}
				for _, p := range r.ByMem {
					rows = append(rows, []string{"mem", strconv.Itoa(p.PID), p.Comm, p.State, fmt.Sprintf("%.1f%%", p.CPUPct), fmt.Sprint(p.RSSBytes), p.ServiceName})
				}
				e.table("cli.table.node.telemetry.top", rows)
			})
		}}
	telTop.Flags().IntVar(&topLimit, "limit", 10, "maximum processes per ranking")
	telStream := &cobra.Command{Use: "stream [NODE]", Short: "stream live host telemetry snapshots (all visible nodes or one NODE)", Args: cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var nodeID string
			if len(a) == 1 {
				nodeID = a[0]
			}
			c, env, err := e.connect(api.OpNodeTelemetryStream, true)
			if err != nil {
				return err
			}
			defer c.Close()
			return c.StreamAs(env, api.OpNodeTelemetryStream, api.NodeTelemetryStreamParams{NodeID: nodeID}, func(raw json.RawMessage, more bool) error {
				if !more {
					return nil
				}
				if e.json {
					_, err := fmt.Fprintf(e.out, "%s\n", raw)
					return err
				}
				var snap api.NodeTelemetrySnapshot
				if err := json.Unmarshal(raw, &snap); err != nil {
					return err
				}
				_, err := fmt.Fprintf(e.out, "%d %s cpu=%s mem=%s net=%s\n",
					snap.TimestampUnix, snap.NodeID,
					fmtPct(snap.CPUPercent),
					fmtU64Pair(snap.MemUsedBytes, snap.MemTotalBytes),
					fmtRatePair(snap.NetRxBytesPerSec, snap.NetTxBytesPerSec))
				return err
			})
		}}
	telemetry := group("telemetry", "real-time host telemetry and monthly traffic", telLatest, telSeries, telTraffic, telTop, telStream)

	return group("node", "multi-node hub directory, join tokens, desired state, sync and restore",
		hub, token, join, enroll, leave, list, show, rename, revoke, labels, desired, sync, restore, telemetry)
}
