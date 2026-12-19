package node_test

import (
	"context"
	"encoding/json"
	"runtime"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	nodemod "github.com/A1rcreach/AirCLI-CTL/internal/control/app/node"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/nodekit"
)

func TestHubLocalNodeInDirectory(t *testing.T) {
	hubStore := nodekit.NewStore()
	idgen := ids.Random{Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}
	hub := &nodemod.Module{Env: module.Env{IDs: idgen, Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}, Store: hubStore}
	call := nodekit.Caller(t, hub)
	st0, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{Listen: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	status := st0.(api.NodeHubStatusResult)
	if status.NodeID == "" {
		t.Fatal("hub status missing node_id")
	}
	list, err := call(api.OpNodeList, "admin", &api.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	nodes := list.(api.NodeListResult).Nodes
	if len(nodes) != 1 || nodes[0].ID != status.NodeID || nodes[0].Name != dn.LocalHubNodeName {
		t.Fatalf("want localhost node got %+v", nodes)
	}
	st1, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{HeartbeatSec: 20, OfflineSec: 60})
	if err != nil {
		t.Fatal(err)
	}
	if st1.(api.NodeHubStatusResult).NodeID != status.NodeID {
		t.Fatalf("node_id must stay stable: %s vs %s", status.NodeID, st1.(api.NodeHubStatusResult).NodeID)
	}
	if _, err := call(api.OpNodeHubDisable, "admin", &api.Empty{}); err != nil {
		t.Fatal(err)
	}
	list2, _ := call(api.OpNodeList, "admin", &api.Empty{})
	if len(list2.(api.NodeListResult).Nodes) != 0 {
		t.Fatalf("disable must remove local hub node, got %+v", list2)
	}
	stOff := nodekit.HubStatus(t, call)
	if stOff.Mode != "off" || stOff.NodeID != "" {
		t.Fatalf("after disable %+v", stOff)
	}
}

func TestHubLocalRestoreTargetConfirm(t *testing.T) {
	hubStore := nodekit.NewStore()
	idgen := ids.Random{Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}
	raw := []byte("hub-target-archive")
	sum := sha256hex.Sum(raw)
	archSrc := &nodemod.MemArchive{ByName: map[string][]byte{"web/web-1.tgz": raw}}
	archHub := &nodemod.MemArchive{}
	hub := &nodemod.Module{Env: module.Env{IDs: idgen, Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}, Store: hubStore, Archives: archHub}
	call := nodekit.Caller(t, hub)
	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{}); err != nil {
		t.Fatal(err)
	}
	hubID := nodekit.HubStatus(t, call).NodeID
	tok, err := call(api.OpNodeTokenCreate, "admin", &api.NodeTokenCreateParams{Kind: "reusable", Uses: 3})
	if err != nil {
		t.Fatal(err)
	}
	srcID := joinNode(t, call, idgen, tok.(api.NodeTokenCreateResult).Token, "edge-src")
	_, _ = hub.SessionCall(context.Background(), srcID, api.OpNodeHeartbeat, &api.NodeHeartbeatParams{NodeID: srcID})
	_, _ = hub.SessionCall(context.Background(), hubID, api.OpNodeHeartbeat, &api.NodeHeartbeatParams{NodeID: hubID})

	created, err := call(api.OpNodeRestoreCreate, "admin", &api.NodeRestoreCreateParams{
		SourceNodeID: srcID, TargetNodeID: hubID, ServiceName: "web", Archive: "web-1.tgz", ContentSHA256: sum,
		Remaps: []api.NodeRestoreRemap{{RunAsUser: "app", RunAsGroup: "app"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	jobID := created.(api.NodeRestoreCreateResult).Job.ID
	srcMod := &nodemod.Module{Env: hub.Env, Store: hubStore, Archives: archSrc}
	srcTun := nodemod.NewInprocTunnel(context.Background(), srcID, srcMod)
	hubTun := nodemod.NewInprocTunnel(context.Background(), hubID, hub)
	hub.Registry().Register(srcID, srcTun)
	hub.Registry().Register(hubID, hubTun)
	defer srcTun.Close()
	defer hubTun.Close()
	if err := hub.RelayRestore(context.Background(), jobID); err != nil {
		t.Fatal(err)
	}
	show, _ := call(api.OpNodeRestoreShow, "admin", &api.NodeRestoreShowParams{ID: jobID})
	job := show.(api.NodeRestoreJob)
	if job.Phase != "committing" || len(job.TargetResults) != 1 || job.TargetResults[0].Phase != "staged" {
		t.Fatalf("want committing/staged got %+v", job)
	}
	if err := hub.ReportRestoreConfirm(context.Background(), jobID, "web", "web-1.tgz", sum, true, ""); err != nil {
		t.Fatal(err)
	}
	showOK, _ := call(api.OpNodeRestoreShow, "admin", &api.NodeRestoreShowParams{ID: jobID})
	okJob := showOK.(api.NodeRestoreJob)
	if okJob.Phase != "succeeded" || okJob.TargetResults[0].Phase != "applied" {
		t.Fatalf("want succeeded/applied got %+v", okJob)
	}
}

func TestHubLocalRestoreSource(t *testing.T) {
	hubStore := nodekit.NewStore()
	idgen := ids.Random{Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}
	raw := []byte("hub-source-archive")
	sum := sha256hex.Sum(raw)
	archHub := &nodemod.MemArchive{ByName: map[string][]byte{"api/api-1.tgz": raw}}
	archDst := &nodemod.MemArchive{}
	hub := &nodemod.Module{Env: module.Env{IDs: idgen, Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}, Store: hubStore, Archives: archHub}
	call := nodekit.Caller(t, hub)
	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{}); err != nil {
		t.Fatal(err)
	}
	hubID := nodekit.HubStatus(t, call).NodeID
	tok, _ := call(api.OpNodeTokenCreate, "admin", &api.NodeTokenCreateParams{Kind: "reusable", Uses: 3})
	dstID := joinNode(t, call, idgen, tok.(api.NodeTokenCreateResult).Token, "edge-dst")
	_, _ = hub.SessionCall(context.Background(), hubID, api.OpNodeHeartbeat, &api.NodeHeartbeatParams{NodeID: hubID})
	_, _ = hub.SessionCall(context.Background(), dstID, api.OpNodeHeartbeat, &api.NodeHeartbeatParams{NodeID: dstID})

	dstStore := nodekit.NewStore()
	dstMod := &nodemod.Module{Env: hub.Env, Store: dstStore, Archives: archDst}
	enrollSpokeAs(t, hub, dstMod, dstID)

	created, err := call(api.OpNodeRestoreCreate, "admin", &api.NodeRestoreCreateParams{
		SourceNodeID: hubID, TargetNodeID: dstID, ServiceName: "api", Archive: "api-1.tgz", ContentSHA256: sum,
		Remaps: []api.NodeRestoreRemap{{RunAsUser: "app", RunAsGroup: "app"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	jobID := created.(api.NodeRestoreCreateResult).Job.ID
	hubTun := nodemod.NewInprocTunnel(context.Background(), hubID, hub)
	dstTun := nodemod.NewInprocTunnel(context.Background(), dstID, dstMod)
	hub.Registry().Register(hubID, hubTun)
	hub.Registry().Register(dstID, dstTun)
	defer hubTun.Close()
	defer dstTun.Close()
	if err := hub.RelayRestore(context.Background(), jobID); err != nil {
		t.Fatal(err)
	}
	show, _ := call(api.OpNodeRestoreShow, "admin", &api.NodeRestoreShowParams{ID: jobID})
	job := show.(api.NodeRestoreJob)
	if len(job.TargetResults) != 1 || job.TargetResults[0].Phase != "staged" {
		t.Fatalf("want staged got %+v", job)
	}
	if err := peerWorkReportConfirm(t, hub, dstID, jobID, true, ""); err != nil {
		t.Fatal(err)
	}
	showOK, _ := call(api.OpNodeRestoreShow, "admin", &api.NodeRestoreShowParams{ID: jobID})
	if showOK.(api.NodeRestoreJob).Phase != "succeeded" {
		t.Fatalf("want succeeded got %+v", showOK)
	}
}

func TestHubLocalSyncSourceAndTarget(t *testing.T) {
	hubStore := nodekit.NewStore()
	idgen := ids.Random{Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}
	body := json.RawMessage([]byte("{\"rules\":[]}"))
	portHub := &nodemod.MemPortable{Objects: map[string]json.RawMessage{"role_template/member": body}}
	portEdge := &nodemod.MemPortable{Objects: map[string]json.RawMessage{}}
	hub := &nodemod.Module{Env: module.Env{IDs: idgen, Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}, Store: hubStore, Portable: portHub}
	call := nodekit.Caller(t, hub)
	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{}); err != nil {
		t.Fatal(err)
	}
	hubID := nodekit.HubStatus(t, call).NodeID
	tok, _ := call(api.OpNodeTokenCreate, "admin", &api.NodeTokenCreateParams{Kind: "reusable", Uses: 5})
	edgeID := joinNode(t, call, idgen, tok.(api.NodeTokenCreateResult).Token, "edge")
	_, _ = hub.SessionCall(context.Background(), hubID, api.OpNodeHeartbeat, &api.NodeHeartbeatParams{NodeID: hubID})
	_, _ = hub.SessionCall(context.Background(), edgeID, api.OpNodeHeartbeat, &api.NodeHeartbeatParams{NodeID: edgeID})

	edgeStore := nodekit.NewStore()
	edge := &nodemod.Module{Env: hub.Env, Store: edgeStore, Portable: portEdge}
	enrollSpokeAs(t, hub, edge, edgeID)

	// Hub as source → edge target
	created, err := call(api.OpNodeSyncCreate, "admin", &api.NodeSyncCreateParams{
		SourceNodeID: hubID, Targets: []string{edgeID},
		Objects: []api.NodeSyncObjectRef{{Kind: "role_template", Name: "member"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	jobID := created.(api.NodeSyncCreateResult).Job.ID
	if err := driveNode(t, hub, hub, hubID); err != nil {
		t.Fatal(err)
	}
	if err := driveNode(t, hub, edge, edgeID); err != nil {
		t.Fatal(err)
	}
	show, _ := call(api.OpNodeSyncShow, "admin", &api.NodeSyncShowParams{ID: jobID})
	if show.(api.NodeSyncJob).Phase != "succeeded" {
		t.Fatalf("hub→edge want succeeded got %+v", show)
	}
	if _, ok := portEdge.Objects["role_template/member"]; !ok {
		t.Fatal("edge missing object")
	}

	// Edge as source → hub target
	portEdge.Objects["role_template/ops"] = json.RawMessage([]byte("{\"rules\":[1]}"))
	created2, err := call(api.OpNodeSyncCreate, "admin", &api.NodeSyncCreateParams{
		SourceNodeID: edgeID, Targets: []string{hubID},
		Objects: []api.NodeSyncObjectRef{{Kind: "role_template", Name: "ops"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	job2 := created2.(api.NodeSyncCreateResult).Job.ID
	if err := driveNode(t, hub, edge, edgeID); err != nil {
		t.Fatal(err)
	}
	if err := driveNode(t, hub, hub, hubID); err != nil {
		t.Fatal(err)
	}
	show2, _ := call(api.OpNodeSyncShow, "admin", &api.NodeSyncShowParams{ID: job2})
	if show2.(api.NodeSyncJob).Phase != "succeeded" {
		t.Fatalf("edge→hub want succeeded got %+v", show2)
	}
	if _, ok := portHub.Objects["role_template/ops"]; !ok {
		t.Fatal("hub missing object")
	}
}

func TestHubLocalRestoreCancelCleansStage(t *testing.T) {
	hubStore := nodekit.NewStore()
	idgen := ids.Random{Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}
	raw := []byte("cancel-hub-archive")
	sum := sha256hex.Sum(raw)
	archSrc := &nodemod.MemArchive{ByName: map[string][]byte{"web/web-1.tgz": raw}}
	archHub := &nodemod.MemArchive{}
	hub := &nodemod.Module{Env: module.Env{IDs: idgen, Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}, Store: hubStore, Archives: archHub}
	call := nodekit.Caller(t, hub)
	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{}); err != nil {
		t.Fatal(err)
	}
	hubID := nodekit.HubStatus(t, call).NodeID
	tok, _ := call(api.OpNodeTokenCreate, "admin", &api.NodeTokenCreateParams{Kind: "reusable", Uses: 3})
	srcID := joinNode(t, call, idgen, tok.(api.NodeTokenCreateResult).Token, "src")
	_, _ = hub.SessionCall(context.Background(), srcID, api.OpNodeHeartbeat, &api.NodeHeartbeatParams{NodeID: srcID})
	_, _ = hub.SessionCall(context.Background(), hubID, api.OpNodeHeartbeat, &api.NodeHeartbeatParams{NodeID: hubID})

	created, err := call(api.OpNodeRestoreCreate, "admin", &api.NodeRestoreCreateParams{
		SourceNodeID: srcID, TargetNodeID: hubID, ServiceName: "web", Archive: "web-1.tgz", ContentSHA256: sum,
		Remaps: []api.NodeRestoreRemap{{RunAsUser: "app", RunAsGroup: "app"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	jobID := created.(api.NodeRestoreCreateResult).Job.ID
	srcMod := &nodemod.Module{Env: hub.Env, Store: hubStore, Archives: archSrc}
	srcTun := nodemod.NewInprocTunnel(context.Background(), srcID, srcMod)
	hubTun := nodemod.NewInprocTunnel(context.Background(), hubID, hub)
	hub.Registry().Register(srcID, srcTun)
	hub.Registry().Register(hubID, hubTun)
	defer srcTun.Close()
	defer hubTun.Close()
	if err := hub.RelayRestore(context.Background(), jobID); err != nil {
		t.Fatal(err)
	}
	if len(archHub.Staged) == 0 {
		t.Fatal("expected staged archive on hub")
	}
	if _, err := call(api.OpNodeRestoreCancel, "admin", &api.NodeRestoreCancelParams{ID: jobID}); err != nil {
		t.Fatal(err)
	}
	if err := driveNode(t, hub, hub, hubID); err != nil {
		t.Fatal(err)
	}
	if len(archHub.Staged) != 0 {
		t.Fatalf("cancel abort must clear hub staged %+v", archHub.Staged)
	}
}

func TestHubEnableRefusesWhenEnrolled(t *testing.T) {
	store := nodekit.NewStore()
	idgen := ids.Random{Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}
	mod := &nodemod.Module{Env: module.Env{IDs: idgen, Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}, Store: store}
	_ = store.Write(context.Background(), func(r port.NodeRepo) error {
		return r.HubPut(dn.HubState{
			Mode: dn.HubOff, NodeID: "remote-node", HubEndpoint: "192.0.2.1:7443",
			CACertPEM: "ca", NodeCertPEM: "cert", NodeKeyPEM: "key", HeartbeatSec: 30, OfflineSec: 90,
		})
	})
	call := nodekit.Caller(t, mod)
	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{}); err == nil {
		t.Fatal("expected conflict when enrolled")
	}
}

func TestEnrollRefusesWhenHubOn(t *testing.T) {
	store := nodekit.NewStore()
	idgen := ids.Random{Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}
	mod := &nodemod.Module{
		Env: module.Env{IDs: idgen, Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}, Store: store,
		EnrollDial: func(context.Context, string, string, api.NodeJoinParams) (api.NodeJoinResult, error) {
			t.Fatal("must not dial")
			return api.NodeJoinResult{}, nil
		},
	}
	call := nodekit.Caller(t, mod)
	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{}); err != nil {
		t.Fatal(err)
	}
	if _, err := call(api.OpNodeEnroll, "admin", &api.NodeEnrollParams{
		HubEndpoint: "192.0.2.9:7443", CAFingerprint: "ab", Token: "t", Name: "x",
	}); err == nil {
		t.Fatal("expected conflict when hub on")
	}
}

func TestLocalTelemetryTargetAndModeSwitch(t *testing.T) {
	ctx := context.Background()
	store := nodekit.NewStore()
	clk := fixedClock{t: time.Unix(1_700_000_000, 0)}
	idgen := ids.Random{Clock: clk}

	var modeChanges int
	mod := &nodemod.Module{
		Env:   module.Env{IDs: idgen, Clock: clk},
		Store: store,
		OnLocalTelemetryChange: func(context.Context) {
			modeChanges++
		},
	}
	call := nodekit.Caller(t, mod)

	// 1. Fresh standalone (HubOff, not enrolled) -> ("local", true).
	id, active, err := mod.LocalTelemetryTarget(ctx)
	if err != nil || !active || id != "local" {
		t.Fatalf("standalone target=(%q,%v,%v)", id, active, err)
	}

	// 2. Enable Hub -> (hubNodeID, true) and triggers OnLocalTelemetryChange.
	stRes, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{Listen: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	hubNodeID := stRes.(api.NodeHubStatusResult).NodeID
	if modeChanges != 1 {
		t.Fatalf("expected OnLocalTelemetryChange after enable, got %d", modeChanges)
	}
	id, active, err = mod.LocalTelemetryTarget(ctx)
	if err != nil || !active || id != hubNodeID {
		t.Fatalf("hub target=(%q,%v,%v) want %q", id, active, err, hubNodeID)
	}

	// 3. Disable Hub -> back to ("local", true) and triggers OnLocalTelemetryChange.
	if _, err := call(api.OpNodeHubDisable, "admin", &api.Empty{}); err != nil {
		t.Fatal(err)
	}
	if modeChanges != 2 {
		t.Fatalf("expected OnLocalTelemetryChange after disable, got %d", modeChanges)
	}
	id, active, err = mod.LocalTelemetryTarget(ctx)
	if err != nil || !active || id != "local" {
		t.Fatalf("post-disable target=(%q,%v,%v)", id, active, err)
	}

	// 4. Enrolled as remote spoke -> ("", false) so SpokeLoop exclusively owns sampling.
	if err := store.Write(ctx, func(r port.NodeRepo) error {
		return r.HubPut(dn.HubState{
			Mode: dn.HubOff, NodeID: "remote-1", HubEndpoint: "192.0.2.1:7443",
			CACertPEM: "ca", NodeCertPEM: "cert", NodeKeyPEM: "key", HeartbeatSec: 30, OfflineSec: 90,
		})
	}); err != nil {
		t.Fatal(err)
	}
	id, active, err = mod.LocalTelemetryTarget(ctx)
	if err != nil || active || id != "" {
		t.Fatalf("spoke target=(%q,%v,%v) want inactive", id, active, err)
	}
}

func TestNodeShowLocalStandaloneAndHubAlias(t *testing.T) {
	hubStore := nodekit.NewStore()
	now := time.Unix(1_700_000_000, 0)
	idgen := ids.Random{Clock: fixedClock{t: now}}
	mod := &nodemod.Module{Env: module.Env{IDs: idgen, Clock: fixedClock{t: now}}, Store: hubStore}
	call := nodekit.Caller(t, mod)

	// 1. Standalone (HubOff): node.show { id: "local" } resolves first-class local host without creating a directory row.
	res, err := call(api.OpNodeShow, "admin", &api.NodeShowParams{ID: dn.LocalNodeID})
	if err != nil {
		t.Fatalf("standalone node.show(local) failed: %v", err)
	}
	got := res.(api.NodeShowResult)
	if got.Node.ID != dn.LocalNodeID {
		t.Fatalf("want id=%q got %q", dn.LocalNodeID, got.Node.ID)
	}
	if got.Node.Status != string(dn.StatusOnline) {
		t.Fatalf("want status=online got %q", got.Node.Status)
	}
	if got.Node.InventoryStale {
		t.Fatalf("standalone local host should not report inventory_stale=true")
	}
	if got.Node.Labels["role"] != "standalone" || got.Node.Labels["os"] != runtime.GOOS || got.Node.Labels["arch"] != runtime.GOARCH {
		t.Fatalf("unexpected standalone labels: %+v", got.Node.Labels)
	}
	if got.Node.Capabilities == nil {
		t.Fatalf("capabilities should be non-nil slice")
	}
	list, err := call(api.OpNodeList, "admin", &api.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	if len(list.(api.NodeListResult).Nodes) != 0 {
		t.Fatalf("standalone node.show(local) must not fabricate directory rows, got %+v", list)
	}

	// 2. Unknown id still returns NotFound.
	if _, err := call(api.OpNodeShow, "admin", &api.NodeShowParams{ID: "nonexistent"}); fault.KindOf(err) != fault.NotFound {
		t.Fatalf("want NotFound for nonexistent node, got %v", err)
	}

	// 3. HubOn: node.show { id: "local" } resolves alias to the real local Hub directory node.
	stRes, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{Listen: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	hubNodeID := stRes.(api.NodeHubStatusResult).NodeID
	aliasRes, err := call(api.OpNodeShow, "admin", &api.NodeShowParams{ID: dn.LocalNodeID})
	if err != nil {
		t.Fatalf("cluster node.show(local) failed: %v", err)
	}
	alias := aliasRes.(api.NodeShowResult)
	if alias.Node.ID != hubNodeID || alias.Node.Name != dn.LocalHubNodeName || alias.Node.Labels["role"] != "hub" {
		t.Fatalf("want hub directory node %q got %+v", hubNodeID, alias.Node)
	}
}
