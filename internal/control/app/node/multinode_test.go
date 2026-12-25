package node_test

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	nodemod "github.com/A1rcreach/AirCLI-CTL/internal/control/app/node"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/nodekit"
)

func TestSyncApplySuccessAndFailure(t *testing.T) {
	hubStore := nodekit.NewStore()
	idgen := ids.Random{Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}
	body := json.RawMessage([]byte("{\"rules\":[]}"))
	portA := &nodemod.MemPortable{Objects: map[string]json.RawMessage{"role_template/member": body}}
	portB := &nodemod.MemPortable{Objects: map[string]json.RawMessage{}}
	hub := &nodemod.Module{Env: module.Env{IDs: idgen, Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}, Store: hubStore, Portable: portA}
	spoke := &nodemod.Module{Env: module.Env{IDs: idgen, Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}, Store: nodekit.NewStore(), Portable: portB, Plans: &nodemod.MemPlan{}}

	call := nodekit.Caller(t, hub)
	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{Listen: "127.0.0.1:0"}); err != nil {
		t.Fatal(err)
	}
	tok, err := call(api.OpNodeTokenCreate, "admin", &api.NodeTokenCreateParams{Kind: "reusable", Uses: 5})
	if err != nil {
		t.Fatal(err)
	}
	secret := tok.(api.NodeTokenCreateResult).Token

	srcID := joinNode(t, call, idgen, secret, "src")
	dstID := joinNode(t, call, idgen, secret, "dst")

	if _, err := hub.SessionCall(context.Background(), srcID, api.OpNodeHeartbeat, &api.NodeHeartbeatParams{NodeID: srcID}); err != nil {
		t.Fatal(err)
	}
	if _, err := hub.SessionCall(context.Background(), dstID, api.OpNodeHeartbeat, &api.NodeHeartbeatParams{NodeID: dstID}); err != nil {
		t.Fatal(err)
	}

	enrollSpokeAs(t, hub, spoke, dstID)

	created, err := call(api.OpNodeSyncCreate, "admin", &api.NodeSyncCreateParams{
		SourceNodeID: srcID, Targets: []string{dstID},
		Objects: []api.NodeSyncObjectRef{{Kind: "role_template", Name: "member"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	job := created.(api.NodeSyncCreateResult).Job
	if job.Phase != "prepared" {
		t.Fatalf("create phase want prepared got %s", job.Phase)
	}

	srcSpoke := &nodemod.Module{Env: hub.Env, Store: hubStore, Portable: portA}
	if err := driveNode(t, hub, srcSpoke, srcID); err != nil {
		t.Fatal(err)
	}
	if err := driveNode(t, hub, spoke, dstID); err != nil {
		t.Fatal(err)
	}
	show, err := call(api.OpNodeSyncShow, "admin", &api.NodeSyncShowParams{ID: job.ID})
	if err != nil {
		t.Fatal(err)
	}
	got := show.(api.NodeSyncJob)
	if got.Phase != "succeeded" {
		t.Fatalf("want succeeded got %+v", got)
	}
	if _, ok := portB.Objects["role_template/member"]; !ok {
		t.Fatal("target missing object")
	}

	portB.FailApply = true
	created2, err := call(api.OpNodeSyncCreate, "admin", &api.NodeSyncCreateParams{
		SourceNodeID: srcID, Targets: []string{dstID},
		Objects: []api.NodeSyncObjectRef{{Kind: "role_template", Name: "member"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	job2 := created2.(api.NodeSyncCreateResult).Job
	if err := driveNode(t, hub, srcSpoke, srcID); err != nil {
		t.Fatal(err)
	}
	if err := driveNode(t, hub, spoke, dstID); err != nil {
		t.Fatal(err)
	}
	show2, err := call(api.OpNodeSyncShow, "admin", &api.NodeSyncShowParams{ID: job2.ID})
	if err != nil {
		t.Fatal(err)
	}
	if show2.(api.NodeSyncJob).Phase != "failed" {
		t.Fatalf("want failed got %+v", show2)
	}
}

func TestRestoreRequiresRemapsAndTargetResult(t *testing.T) {
	hubStore := nodekit.NewStore()
	idgen := ids.Random{Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}
	raw := []byte("archive-bytes")
	sum := sha256hex.Sum(raw)
	archSrc := &nodemod.MemArchive{ByName: map[string][]byte{"web/web-1.tgz": raw}}
	archDst := &nodemod.MemArchive{}
	hub := &nodemod.Module{Env: module.Env{IDs: idgen, Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}, Store: hubStore, Archives: archSrc}
	call := nodekit.Caller(t, hub)
	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{}); err != nil {
		t.Fatal(err)
	}
	tok, err := call(api.OpNodeTokenCreate, "admin", &api.NodeTokenCreateParams{Kind: "reusable", Uses: 5})
	if err != nil {
		t.Fatal(err)
	}
	secret := tok.(api.NodeTokenCreateResult).Token
	srcID := joinNode(t, call, idgen, secret, "src")
	dstID := joinNode(t, call, idgen, secret, "dst")
	_, _ = hub.SessionCall(context.Background(), srcID, api.OpNodeHeartbeat, &api.NodeHeartbeatParams{NodeID: srcID})
	_, _ = hub.SessionCall(context.Background(), dstID, api.OpNodeHeartbeat, &api.NodeHeartbeatParams{NodeID: dstID})

	if _, err := call(api.OpNodeRestoreCreate, "admin", &api.NodeRestoreCreateParams{
		SourceNodeID: srcID, TargetNodeID: dstID, ServiceName: "web", Archive: "web-1.tgz", ContentSHA256: sum,
	}); err == nil {
		t.Fatal("expected remap required")
	}

	created, err := call(api.OpNodeRestoreCreate, "admin", &api.NodeRestoreCreateParams{
		SourceNodeID: srcID, TargetNodeID: dstID, ServiceName: "web", Archive: "web-1.tgz", ContentSHA256: sum,
		Remaps: []api.NodeRestoreRemap{{RunAsUser: "app", RunAsGroup: "app"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	job := created.(api.NodeRestoreCreateResult).Job
	if job.Phase != "prepared" {
		t.Fatalf("phase %s", job.Phase)
	}

	srcMod := &nodemod.Module{Env: hub.Env, Store: hubStore, Archives: archSrc}
	dstMod := &nodemod.Module{Env: hub.Env, Store: nodekit.NewStore(), Archives: archDst}
	enrollSpokeAs(t, hub, dstMod, dstID)

	srcTun := nodemod.NewInprocTunnel(context.Background(), srcID, srcMod)
	dstTun := nodemod.NewInprocTunnel(context.Background(), dstID, dstMod)
	hub.Registry().Register(srcID, srcTun)
	hub.Registry().Register(dstID, dstTun)
	defer srcTun.Close()
	defer dstTun.Close()

	if err := hub.RelayRestore(context.Background(), job.ID); err != nil {
		t.Fatal(err)
	}
	show, err := call(api.OpNodeRestoreShow, "admin", &api.NodeRestoreShowParams{ID: job.ID})
	if err != nil {
		t.Fatal(err)
	}
	got := show.(api.NodeRestoreJob)
	if got.Phase == "succeeded" {
		t.Fatalf("staging must not succeed the job: %+v", got)
	}
	if got.Phase != "committing" {
		t.Fatalf("want committing after stage got %+v", got)
	}
	if len(got.TargetResults) != 1 || got.TargetResults[0].Phase != "staged" {
		t.Fatalf("want target staged got %+v", got.TargetResults)
	}
	if len(archDst.Staged) != 1 {
		t.Fatalf("staged %+v", archDst.Staged)
	}

	if err := peerWorkReportConfirm(t, hub, dstID, job.ID, false, "remap conflict"); err != nil {
		t.Fatal(err)
	}
	showFail, _ := call(api.OpNodeRestoreShow, "admin", &api.NodeRestoreShowParams{ID: job.ID})
	failJob := showFail.(api.NodeRestoreJob)
	if failJob.Phase == "succeeded" {
		t.Fatalf("confirm failure must not succeed: %+v", failJob)
	}
	if failJob.Phase != "committing" {
		t.Fatalf("want committing after confirm fail got %+v", failJob)
	}
	if len(failJob.TargetResults) != 1 || failJob.TargetResults[0].Phase != "staged" {
		t.Fatalf("want still staged after confirm fail %+v", failJob.TargetResults)
	}
	if failJob.Error == "" {
		t.Fatal("want error retained after confirm fail")
	}

	if err := peerWorkReportConfirm(t, hub, dstID, job.ID, true, ""); err != nil {
		t.Fatal(err)
	}
	showOK, _ := call(api.OpNodeRestoreShow, "admin", &api.NodeRestoreShowParams{ID: job.ID})
	okJob := showOK.(api.NodeRestoreJob)
	if okJob.Phase != "succeeded" {
		t.Fatalf("want succeeded after confirm ok got %+v", okJob)
	}
	if len(okJob.TargetResults) != 1 || okJob.TargetResults[0].Phase != "applied" {
		t.Fatalf("want applied %+v", okJob.TargetResults)
	}

	archDst.FailStage = true
	created2, err := call(api.OpNodeRestoreCreate, "admin", &api.NodeRestoreCreateParams{
		SourceNodeID: srcID, TargetNodeID: dstID, ServiceName: "web", Archive: "web-1.tgz", ContentSHA256: sum,
		Remaps: []api.NodeRestoreRemap{{RunAsUser: "app", RunAsGroup: "app"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	job2 := created2.(api.NodeRestoreCreateResult).Job
	if err := hub.RelayRestore(context.Background(), job2.ID); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	var show2 any
	for {
		show2, _ = call(api.OpNodeRestoreShow, "admin", &api.NodeRestoreShowParams{ID: job2.ID})
		if show2.(api.NodeRestoreJob).Phase == "failed" || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if show2.(api.NodeRestoreJob).Phase != "failed" {
		t.Fatalf("want failed %+v", show2)
	}
}

func TestRestoreConfirmPersistsAcrossRestart(t *testing.T) {
	hubStore := nodekit.NewStore()
	idgen := ids.Random{Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}
	raw := []byte("archive-bytes")
	sum := sha256hex.Sum(raw)
	archSrc := &nodemod.MemArchive{ByName: map[string][]byte{"web/web-1.tgz": raw}}
	archDst := &nodemod.MemArchive{}
	hub := &nodemod.Module{Env: module.Env{IDs: idgen, Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}, Store: hubStore, Archives: archSrc}
	call := nodekit.Caller(t, hub)
	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{}); err != nil {
		t.Fatal(err)
	}
	tok, err := call(api.OpNodeTokenCreate, "admin", &api.NodeTokenCreateParams{Kind: "reusable", Uses: 5})
	if err != nil {
		t.Fatal(err)
	}
	secret := tok.(api.NodeTokenCreateResult).Token
	srcID := joinNode(t, call, idgen, secret, "src")
	dstID := joinNode(t, call, idgen, secret, "dst")
	_, _ = hub.SessionCall(context.Background(), srcID, api.OpNodeHeartbeat, &api.NodeHeartbeatParams{NodeID: srcID})
	_, _ = hub.SessionCall(context.Background(), dstID, api.OpNodeHeartbeat, &api.NodeHeartbeatParams{NodeID: dstID})

	created, err := call(api.OpNodeRestoreCreate, "admin", &api.NodeRestoreCreateParams{
		SourceNodeID: srcID, TargetNodeID: dstID, ServiceName: "web", Archive: "web-1.tgz", ContentSHA256: sum,
		Remaps: []api.NodeRestoreRemap{{RunAsUser: "app", RunAsGroup: "app"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	jobID := created.(api.NodeRestoreCreateResult).Job.ID
	srcMod := &nodemod.Module{Env: hub.Env, Store: hubStore, Archives: archSrc}
	dstStore := nodekit.NewStore()
	dstMod := &nodemod.Module{Env: hub.Env, Store: dstStore, Archives: archDst}
	enrollSpokeAs(t, hub, dstMod, dstID)
	srcTun := nodemod.NewInprocTunnel(context.Background(), srcID, srcMod)
	dstTun := nodemod.NewInprocTunnel(context.Background(), dstID, dstMod)
	hub.Registry().Register(srcID, srcTun)
	hub.Registry().Register(dstID, dstTun)
	defer srcTun.Close()
	defer dstTun.Close()
	if err := hub.RelayRestore(context.Background(), jobID); err != nil {
		t.Fatal(err)
	}

	dstMod.OutboundDial = func(context.Context, string, string, string, string) (nodemod.SessionPeer, error) {
		return nil, fmt.Errorf("hub unreachable")
	}
	if err := dstMod.ReportRestoreConfirm(context.Background(), jobID, "web", "web-1.tgz", sum, true, ""); err == nil {
		t.Fatal("expected report failure")
	}
	var pending int
	_ = dstStore.Read(context.Background(), func(r port.NodeRepo) error {
		list, err := r.PendingConfirmList()
		pending = len(list)
		return err
	})
	if pending != 1 {
		t.Fatalf("want 1 pending confirm, got %d", pending)
	}
	show, _ := call(api.OpNodeRestoreShow, "admin", &api.NodeRestoreShowParams{ID: jobID})
	if show.(api.NodeRestoreJob).Phase == "succeeded" {
		t.Fatal("must not succeed before hub accepts confirm")
	}

	// Restart: new module, same store, no in-memory queue.
	dst2 := &nodemod.Module{Env: hub.Env, Store: dstStore, Archives: archDst}
	peer := &inprocTestPeer{Hub: hub, NodeID: dstID}
	if err := dst2.FlushPendingConfirms(context.Background(), peer); err != nil {
		t.Fatal(err)
	}
	showOK, _ := call(api.OpNodeRestoreShow, "admin", &api.NodeRestoreShowParams{ID: jobID})
	okJob := showOK.(api.NodeRestoreJob)
	if okJob.Phase != "succeeded" {
		t.Fatalf("want succeeded after flush got %+v", okJob)
	}
	_ = dstStore.Read(context.Background(), func(r port.NodeRepo) error {
		list, err := r.PendingConfirmList()
		if len(list) != 0 {
			t.Fatalf("pending left %+v", list)
		}
		return err
	})
}

func TestRestoreCancelAbortsStagedAndIgnoresConfirm(t *testing.T) {
	hubStore := nodekit.NewStore()
	idgen := ids.Random{Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}
	raw := []byte("archive-bytes")
	sum := sha256hex.Sum(raw)
	archSrc := &nodemod.MemArchive{ByName: map[string][]byte{"web/web-1.tgz": raw}}
	archDst := &nodemod.MemArchive{}
	hub := &nodemod.Module{Env: module.Env{IDs: idgen, Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}, Store: hubStore, Archives: archSrc}
	call := nodekit.Caller(t, hub)
	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{}); err != nil {
		t.Fatal(err)
	}
	tok, _ := call(api.OpNodeTokenCreate, "admin", &api.NodeTokenCreateParams{Kind: "reusable", Uses: 5})
	secret := tok.(api.NodeTokenCreateResult).Token
	srcID := joinNode(t, call, idgen, secret, "src")
	dstID := joinNode(t, call, idgen, secret, "dst")
	_, _ = hub.SessionCall(context.Background(), srcID, api.OpNodeHeartbeat, &api.NodeHeartbeatParams{NodeID: srcID})
	_, _ = hub.SessionCall(context.Background(), dstID, api.OpNodeHeartbeat, &api.NodeHeartbeatParams{NodeID: dstID})
	created, err := call(api.OpNodeRestoreCreate, "admin", &api.NodeRestoreCreateParams{
		SourceNodeID: srcID, TargetNodeID: dstID, ServiceName: "web", Archive: "web-1.tgz", ContentSHA256: sum,
		Remaps: []api.NodeRestoreRemap{{RunAsUser: "app", RunAsGroup: "app"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	jobID := created.(api.NodeRestoreCreateResult).Job.ID
	srcMod := &nodemod.Module{Env: hub.Env, Store: hubStore, Archives: archSrc}
	dstMod := &nodemod.Module{Env: hub.Env, Store: nodekit.NewStore(), Archives: archDst}
	enrollSpokeAs(t, hub, dstMod, dstID)
	srcTun := nodemod.NewInprocTunnel(context.Background(), srcID, srcMod)
	dstTun := nodemod.NewInprocTunnel(context.Background(), dstID, dstMod)
	hub.Registry().Register(srcID, srcTun)
	hub.Registry().Register(dstID, dstTun)
	defer srcTun.Close()
	defer dstTun.Close()
	if err := hub.RelayRestore(context.Background(), jobID); err != nil {
		t.Fatal(err)
	}
	if len(archDst.Staged) != 1 {
		t.Fatalf("want staged got %+v", archDst.Staged)
	}
	if _, err := call(api.OpNodeRestoreCancel, "admin", &api.NodeRestoreCancelParams{ID: jobID}); err != nil {
		t.Fatal(err)
	}
	if err := driveNode(t, hub, dstMod, dstID); err != nil {
		t.Fatal(err)
	}
	if len(archDst.Staged) != 0 {
		t.Fatalf("abort must clear staged got %+v", archDst.Staged)
	}
	show, _ := call(api.OpNodeRestoreShow, "admin", &api.NodeRestoreShowParams{ID: jobID})
	got := show.(api.NodeRestoreJob)
	if got.Phase != "cancelled" {
		t.Fatalf("want cancelled %+v", got)
	}
	if len(got.TargetResults) != 1 || got.TargetResults[0].Phase != "failed" {
		t.Fatalf("want target failed after abort %+v", got.TargetResults)
	}
	if err := peerWorkReportConfirm(t, hub, dstID, jobID, true, ""); err != nil {
		t.Fatal(err)
	}
	show2, _ := call(api.OpNodeRestoreShow, "admin", &api.NodeRestoreShowParams{ID: jobID})
	if show2.(api.NodeRestoreJob).Phase != "cancelled" {
		t.Fatalf("confirm must not revive cancelled job %+v", show2)
	}
}

func TestFlushConfirmHubRejectDoesNotBlockSessionOrOthers(t *testing.T) {
	hubStore := nodekit.NewStore()
	idgen := ids.Random{Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}
	raw := []byte("archive-bytes")
	sum := sha256hex.Sum(raw)
	archSrc := &nodemod.MemArchive{ByName: map[string][]byte{"web/web-1.tgz": raw}}
	archDst := &nodemod.MemArchive{}
	hub := &nodemod.Module{Env: module.Env{IDs: idgen, Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}, Store: hubStore, Archives: archSrc}
	call := nodekit.Caller(t, hub)
	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{}); err != nil {
		t.Fatal(err)
	}
	tok, err := call(api.OpNodeTokenCreate, "admin", &api.NodeTokenCreateParams{Kind: "reusable", Uses: 5})
	if err != nil {
		t.Fatal(err)
	}
	secret := tok.(api.NodeTokenCreateResult).Token
	srcID := joinNode(t, call, idgen, secret, "src")
	dstID := joinNode(t, call, idgen, secret, "dst")
	_, _ = hub.SessionCall(context.Background(), srcID, api.OpNodeHeartbeat, &api.NodeHeartbeatParams{NodeID: srcID})
	_, _ = hub.SessionCall(context.Background(), dstID, api.OpNodeHeartbeat, &api.NodeHeartbeatParams{NodeID: dstID})

	early, err := call(api.OpNodeRestoreCreate, "admin", &api.NodeRestoreCreateParams{
		SourceNodeID: srcID, TargetNodeID: dstID, ServiceName: "web", Archive: "web-1.tgz", ContentSHA256: sum,
		Remaps: []api.NodeRestoreRemap{{RunAsUser: "app", RunAsGroup: "app"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	earlyID := early.(api.NodeRestoreCreateResult).Job.ID

	okCreated, err := call(api.OpNodeRestoreCreate, "admin", &api.NodeRestoreCreateParams{
		SourceNodeID: srcID, TargetNodeID: dstID, ServiceName: "web", Archive: "web-1.tgz", ContentSHA256: sum,
		Remaps: []api.NodeRestoreRemap{{RunAsUser: "app", RunAsGroup: "app"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	okID := okCreated.(api.NodeRestoreCreateResult).Job.ID

	srcMod := &nodemod.Module{Env: hub.Env, Store: hubStore, Archives: archSrc}
	dstStore := nodekit.NewStore()
	dstMod := &nodemod.Module{Env: hub.Env, Store: dstStore, Archives: archDst}
	enrollSpokeAs(t, hub, dstMod, dstID)

	// Stage only okID: cancel earlyID first, then relay okID.
	if _, err := call(api.OpNodeRestoreCancel, "admin", &api.NodeRestoreCancelParams{ID: earlyID}); err != nil {
		t.Fatal(err)
	}
	srcTun := nodemod.NewInprocTunnel(context.Background(), srcID, srcMod)
	dstTun := nodemod.NewInprocTunnel(context.Background(), dstID, dstMod)
	hub.Registry().Register(srcID, srcTun)
	hub.Registry().Register(dstID, dstTun)
	defer srcTun.Close()
	defer dstTun.Close()
	if err := hub.RelayRestore(context.Background(), okID); err != nil {
		t.Fatal(err)
	}
	showOK, _ := call(api.OpNodeRestoreShow, "admin", &api.NodeRestoreShowParams{ID: okID})
	if showOK.(api.NodeRestoreJob).Phase == "succeeded" || len(showOK.(api.NodeRestoreJob).TargetResults) == 0 || showOK.(api.NodeRestoreJob).TargetResults[0].Phase != "staged" {
		t.Fatalf("want okID staged got %+v", showOK)
	}

	// Detach tunnels before creating fresh so no background RelayRestore can race to stage fresh.
	srcTun.Close()
	dstTun.Close()
	hub.Registry().Unregister(srcID, srcTun)
	hub.Registry().Unregister(dstID, dstTun)

	// Queue: temporary reject (confirm before stage on a fresh job) + confirm for staged okID + permanent NotFound.
	fresh, err := call(api.OpNodeRestoreCreate, "admin", &api.NodeRestoreCreateParams{
		SourceNodeID: srcID, TargetNodeID: dstID, ServiceName: "web", Archive: "web-1.tgz", ContentSHA256: sum,
		Remaps: []api.NodeRestoreRemap{{RunAsUser: "app", RunAsGroup: "app"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	freshID := fresh.(api.NodeRestoreCreateResult).Job.ID

	_ = dstStore.Write(context.Background(), func(r port.NodeRepo) error {
		_ = r.PendingConfirmPut(dn.PendingRestoreConfirm{JobID: freshID, Service: "web", Archive: "web-1.tgz", ContentSHA256: sum, NodeID: dstID, OK: true, UpdatedAt: 1})
		_ = r.PendingConfirmPut(dn.PendingRestoreConfirm{JobID: "missing-job", Service: "web", Archive: "web-1.tgz", ContentSHA256: sum, NodeID: dstID, OK: true, UpdatedAt: 2})
		return r.PendingConfirmPut(dn.PendingRestoreConfirm{JobID: okID, Service: "web", Archive: "web-1.tgz", ContentSHA256: sum, NodeID: dstID, OK: true, UpdatedAt: 3})
	})

	peer := &inprocTestPeer{Hub: hub, NodeID: dstID}
	if err := dstMod.FlushPendingConfirms(context.Background(), peer); err != nil {
		t.Fatalf("hub rejects must not fail flush: %v", err)
	}

	var left []string
	_ = dstStore.Read(context.Background(), func(r port.NodeRepo) error {
		list, err := r.PendingConfirmList()
		for _, p := range list {
			left = append(left, p.JobID)
		}
		return err
	})
	if len(left) != 1 || left[0] != freshID {
		t.Fatalf("want only freshID pending (temporary not-staged), got %v", left)
	}
	showDone, _ := call(api.OpNodeRestoreShow, "admin", &api.NodeRestoreShowParams{ID: okID})
	if showDone.(api.NodeRestoreJob).Phase != "succeeded" {
		t.Fatalf("okID should succeed despite earlier rejects: %+v", showDone)
	}

	// Session still works: heartbeat/work.
	if _, err := peer.Heartbeat(context.Background(), api.NodeHeartbeatParams{NodeID: dstID}); err != nil {
		t.Fatalf("heartbeat after reject: %v", err)
	}
}

func TestRestoreCancelAbortClearsPartialAndLateApplyRearms(t *testing.T) {
	hubStore := nodekit.NewStore()
	idgen := ids.Random{Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}
	raw := []byte("archive-bytes")
	sum := sha256hex.Sum(raw)
	archSrc := &nodemod.MemArchive{ByName: map[string][]byte{"web/web-1.tgz": raw}}
	archDst := &nodemod.MemArchive{}
	hub := &nodemod.Module{Env: module.Env{IDs: idgen, Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}, Store: hubStore, Archives: archSrc}
	call := nodekit.Caller(t, hub)
	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{}); err != nil {
		t.Fatal(err)
	}
	tok, _ := call(api.OpNodeTokenCreate, "admin", &api.NodeTokenCreateParams{Kind: "reusable", Uses: 5})
	secret := tok.(api.NodeTokenCreateResult).Token
	srcID := joinNode(t, call, idgen, secret, "src")
	dstID := joinNode(t, call, idgen, secret, "dst")
	_, _ = hub.SessionCall(context.Background(), srcID, api.OpNodeHeartbeat, &api.NodeHeartbeatParams{NodeID: srcID})
	_, _ = hub.SessionCall(context.Background(), dstID, api.OpNodeHeartbeat, &api.NodeHeartbeatParams{NodeID: dstID})
	created, err := call(api.OpNodeRestoreCreate, "admin", &api.NodeRestoreCreateParams{
		SourceNodeID: srcID, TargetNodeID: dstID, ServiceName: "web", Archive: "web-1.tgz", ContentSHA256: sum,
		Remaps: []api.NodeRestoreRemap{{RunAsUser: "app", RunAsGroup: "app"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	jobID := created.(api.NodeRestoreCreateResult).Job.ID
	srcMod := &nodemod.Module{Env: hub.Env, Store: hubStore, Archives: archSrc}
	dstMod := &nodemod.Module{Env: hub.Env, Store: nodekit.NewStore(), Archives: archDst}
	enrollSpokeAs(t, hub, dstMod, dstID)
	if err := driveNode(t, hub, srcMod, srcID); err != nil {
		t.Fatal(err)
	}
	// Simulate in-flight partial before cancel: write partial-like staged entry then cancel+abort.
	archDst.ByName = map[string][]byte{"web/web-1.tgz.partial": []byte("partial")}
	if _, err := call(api.OpNodeRestoreCancel, "admin", &api.NodeRestoreCancelParams{ID: jobID}); err != nil {
		t.Fatal(err)
	}
	// Target still pending — abort work offered.
	if err := driveNode(t, hub, dstMod, dstID); err != nil {
		t.Fatal(err)
	}
	if _, ok := archDst.ByName["web/web-1.tgz.partial"]; ok {
		t.Fatal("abort must remove partial")
	}
	show, _ := call(api.OpNodeRestoreShow, "admin", &api.NodeRestoreShowParams{ID: jobID})
	got := show.(api.NodeRestoreJob)
	if got.Phase != "cancelled" {
		t.Fatalf("want cancelled %+v", got)
	}
	// Late relay after cancel must remain cancelled and leave nothing staged.
	if err := hub.RelayRestore(context.Background(), jobID); err != nil {
		t.Fatal(err)
	}
	show2, _ := call(api.OpNodeRestoreShow, "admin", &api.NodeRestoreShowParams{ID: jobID})
	got2 := show2.(api.NodeRestoreJob)
	if got2.Phase != "cancelled" {
		t.Fatalf("still cancelled %+v", got2)
	}
	if len(archDst.Staged) != 0 {
		t.Fatalf("cancelled job must leave nothing staged %+v", archDst.Staged)
	}
}

func peerWorkReportConfirm(t *testing.T, hub *nodemod.Module, nodeID, jobID string, ok bool, errMsg string) error {
	t.Helper()
	_, err := hub.SessionCall(context.Background(), nodeID, api.OpNodeWorkReport, &api.NodeWorkReportParams{
		NodeID: nodeID, JobID: jobID, Kind: string(dn.WorkRestoreConfirm), OK: ok, Error: errMsg,
	})
	return err
}

func TestDesiredVerifyAndPlanApply(t *testing.T) {
	hubStore := nodekit.NewStore()
	idgen := ids.Random{Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}
	plans := &nodemod.MemPlan{}
	hub := &nodemod.Module{Env: module.Env{IDs: idgen, Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}, Store: hubStore}
	spoke := &nodemod.Module{Env: hub.Env, Store: nodekit.NewStore(), Plans: plans}
	call := nodekit.Caller(t, hub)
	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{}); err != nil {
		t.Fatal(err)
	}
	tok, _ := call(api.OpNodeTokenCreate, "admin", &api.NodeTokenCreateParams{Kind: "once"})
	nodeID := joinNode(t, call, idgen, tok.(api.NodeTokenCreateResult).Token, "edge")
	_, _ = hub.SessionCall(context.Background(), nodeID, api.OpNodeHeartbeat, &api.NodeHeartbeatParams{NodeID: nodeID})
	enrollSpokeAs(t, hub, spoke, nodeID)

	steps, _ := json.Marshal([]api.Step{{Intent: api.IntentServiceStop, Target: "web"}})
	if _, err := call(api.OpNodeDesiredSubmit, "admin", &api.NodeDesiredSubmitParams{NodeID: nodeID, IntentsJSON: string(steps)}); err != nil {
		t.Fatal(err)
	}
	if err := driveNode(t, hub, spoke, nodeID); err != nil {
		t.Fatal(err)
	}
	if len(plans.Steps) != 1 || plans.Steps[0][0].Target != "web" {
		t.Fatalf("plans %+v", plans.Steps)
	}
	list, _ := call(api.OpNodeList, "admin", &api.Empty{})
	nodes := list.(api.NodeListResult).Nodes
	var edge *api.NodeInfo
	for i := range nodes {
		if nodes[i].ID == nodeID {
			edge = &nodes[i]
			break
		}
	}
	if edge == nil || edge.AppliedGen != 1 {
		t.Fatalf("nodes %+v", nodes)
	}
}

type inprocTestPeer struct {
	Hub    *nodemod.Module
	NodeID string
}

func (p *inprocTestPeer) Heartbeat(ctx context.Context, params api.NodeHeartbeatParams) (api.NodeHeartbeatResult, error) {
	out, err := p.Hub.SessionCall(ctx, p.NodeID, api.OpNodeHeartbeat, &params)
	if err != nil {
		return api.NodeHeartbeatResult{}, err
	}
	return out.(api.NodeHeartbeatResult), nil
}

func (p *inprocTestPeer) WorkReport(ctx context.Context, params api.NodeWorkReportParams) error {
	_, err := p.Hub.SessionCall(ctx, p.NodeID, api.OpNodeWorkReport, &params)
	return err
}

func (p *inprocTestPeer) DesiredAck(ctx context.Context, params api.NodeDesiredAckParams) error {
	_, err := p.Hub.SessionCall(ctx, p.NodeID, api.OpNodeDesiredAck, &params)
	return err
}

func (p *inprocTestPeer) InventoryReport(ctx context.Context, params api.NodeInventoryReportParams) error {
	_, err := p.Hub.SessionCall(ctx, p.NodeID, api.OpNodeInventoryReport, &params)
	return err
}

func (p *inprocTestPeer) HostCapabilitiesReport(ctx context.Context, params api.NodeHostCapabilitiesReportParams) error {
	_, err := p.Hub.SessionCall(ctx, p.NodeID, api.OpNodeHostCapabilitiesReport, &params)
	return err
}

func (p *inprocTestPeer) NotifyReport(ctx context.Context, params api.NodeNotifyReportParams) (api.NodeNotifyReportResult, error) {
	out, err := p.Hub.SessionCall(ctx, p.NodeID, api.OpNodeNotifyReport, &params)
	if err != nil {
		return api.NodeNotifyReportResult{}, err
	}
	return out.(api.NodeNotifyReportResult), nil
}
func (p *inprocTestPeer) BackupGrant(ctx context.Context, params api.NodeBackupGrantParams) (api.NodeBackupGrantResult, error) {
	out, err := p.Hub.SessionCall(ctx, p.NodeID, api.OpNodeBackupGrant, &params)
	if err != nil {
		return api.NodeBackupGrantResult{}, err
	}
	return out.(api.NodeBackupGrantResult), nil
}

func (p *inprocTestPeer) BackupReport(ctx context.Context, params api.NodeBackupReportParams) error {
	_, err := p.Hub.SessionCall(ctx, p.NodeID, api.OpNodeBackupReport, &params)
	return err
}

func (p *inprocTestPeer) Close() error { return nil }

func driveNode(t *testing.T, hub, local *nodemod.Module, nodeID string) error {
	t.Helper()
	peer := &inprocTestPeer{Hub: hub, NodeID: nodeID}
	var applied int64
	var ca string
	_ = local.Store.Read(context.Background(), func(r port.NodeRepo) error {
		h, err := r.HubGet()
		if err != nil {
			return err
		}
		ca = h.CACertPEM
		return nil
	})
	if ca == "" {
		_ = hub.Store.Read(context.Background(), func(r port.NodeRepo) error {
			h, err := r.HubGet()
			ca = h.CACertPEM
			return err
		})
	}
	local.PushInventory(context.Background(), peer, nodeID)
	_ = local.PushHostCapabilities(context.Background(), peer, nodeID)
	hb, err := peer.Heartbeat(context.Background(), api.NodeHeartbeatParams{NodeID: nodeID, AppliedGen: applied})
	if err != nil {
		return err
	}
	if hb.Desired != nil {
		pub, err := nodemod.HubSigningPublicFromCA(ca)
		if err != nil {
			return err
		}
		_, err = local.ApplyDesired(context.Background(), nodeID, *hb.Desired, pub, applied)
		ack := api.NodeDesiredAckParams{NodeID: nodeID, Generation: hb.Desired.Generation, OK: err == nil}
		if err != nil {
			ack.Error = err.Error()
		}
		if err := peer.DesiredAck(context.Background(), ack); err != nil {
			return err
		}
	}
	for _, w := range hb.Work {
		ok, payload, sha, errMsg := local.ExecuteWork(context.Background(), w)
		if err := peer.WorkReport(context.Background(), api.NodeWorkReportParams{NodeID: nodeID, WorkID: w.ID, OK: ok, Error: errMsg, PayloadJSON: payload, PayloadSHA256: sha}); err != nil {
			return err
		}
	}
	return nil
}

func enrollSpokeAs(t *testing.T, hub, spoke *nodemod.Module, nodeID string) {
	t.Helper()
	var ca string
	_ = hub.Store.Read(context.Background(), func(r port.NodeRepo) error {
		h, err := r.HubGet()
		if err != nil {
			return err
		}
		ca = h.CACertPEM
		return nil
	})
	_ = spoke.Store.Write(context.Background(), func(r port.NodeRepo) error {
		return r.HubPut(dn.HubState{Mode: dn.HubOff, NodeID: nodeID, HubEndpoint: "inproc", CACertPEM: ca, HeartbeatSec: 30, OfflineSec: 90})
	})
}

func joinNode(t *testing.T, call func(api.Op, string, any) (any, error), idgen ids.IDs, secret, name string) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nodekit.Entropy{IDs: idgen})
	if err != nil {
		t.Fatal(err)
	}
	res, err := call(api.OpNodeJoin, "", &api.NodeJoinParams{Token: secret, Name: name, PublicKey: hex.EncodeToString(pub)})
	if err != nil {
		t.Fatal(err)
	}
	return res.(api.NodeJoinResult).NodeID
}
