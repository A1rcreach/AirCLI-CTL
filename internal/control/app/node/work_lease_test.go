package node_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	nodemod "github.com/A1rcreach/AirCLI-CTL/internal/control/app/node"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/nodekit"
)

func TestWorkLeaseOwnershipEnforcement(t *testing.T) {
	ctx := context.Background()
	clk := fixedClock{t: time.Unix(1_700_000_000, 0)}
	idgen := ids.Random{Clock: clk}
	hubStore := nodekit.NewStore()
	hub := &nodemod.Module{
		Env:   module.Env{IDs: idgen, Clock: clk},
		Store: hubStore,
	}
	call := nodekit.Caller(t, hub)

	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{}); err != nil {
		t.Fatal(err)
	}
	tokA, err := call(api.OpNodeTokenCreate, "admin", &api.NodeTokenCreateParams{Kind: "once"})
	if err != nil {
		t.Fatal(err)
	}
	nodeA := joinNode(t, call, idgen, tokA.(api.NodeTokenCreateResult).Token, "node-a")

	tokB, err := call(api.OpNodeTokenCreate, "admin", &api.NodeTokenCreateParams{Kind: "once"})
	if err != nil {
		t.Fatal(err)
	}
	nodeB := joinNode(t, call, idgen, tokB.(api.NodeTokenCreateResult).Token, "node-b")

	// Create a sync job with source=nodeA, target=nodeB.
	syncRes, err := call(api.OpNodeSyncCreate, "admin", &api.NodeSyncCreateParams{
		SourceNodeID: nodeA,
		Targets:      []string{nodeB},
		Objects:      []api.NodeSyncObjectRef{{Kind: "role_template", Name: "member"}},
		Conflict:     "source_wins",
	})
	if err != nil {
		t.Fatal(err)
	}
	jobID := syncRes.(api.NodeSyncCreateResult).Job.ID

	// Node A heartbeats and receives the opaque extract WorkLease.
	hbA, err := hub.SessionCall(ctx, nodeA, api.OpNodeHeartbeat, &api.NodeHeartbeatParams{NodeID: nodeA})
	if err != nil {
		t.Fatal(err)
	}
	workA := hbA.(api.NodeHeartbeatResult).Work
	if len(workA) != 1 || workA[0].Kind != string(dn.WorkSyncExtract) {
		t.Fatalf("expected 1 extract work item for nodeA, got %+v", workA)
	}
	extractLeaseID := workA[0].ID

	// Attack 1: Node B attempts to poison extract payload using Node A's lease ID.
	poisonPayload := `{"poisoned":true}`
	_, err = hub.SessionCall(ctx, nodeB, api.OpNodeWorkReport, &api.NodeWorkReportParams{
		NodeID:        nodeB,
		WorkID:        extractLeaseID,
		OK:            true,
		PayloadJSON:   poisonPayload,
		PayloadSHA256: sha256hex.Sum([]byte(poisonPayload)),
	})
	if !errors.Is(err, fault.Denied) {
		t.Fatalf("forged extract report by nodeB expected fault.Denied, got %v", err)
	}

	// Attack 2: Node B attempts to fail Node A's sync job with OK:false.
	_, err = hub.SessionCall(ctx, nodeB, api.OpNodeWorkReport, &api.NodeWorkReportParams{
		NodeID: nodeB,
		WorkID: extractLeaseID,
		OK:     false,
		Error:  "forged failure",
	})
	if !errors.Is(err, fault.Denied) {
		t.Fatalf("forged fail report by nodeB expected fault.Denied, got %v", err)
	}

	// Attack 3: Legacy 2-part string work_id is rejected.
	_, err = hub.SessionCall(ctx, nodeA, api.OpNodeWorkReport, &api.NodeWorkReportParams{
		NodeID: nodeA,
		WorkID: jobID + ":extract",
		OK:     false,
		Error:  "legacy format",
	})
	if !errors.Is(err, fault.Invalid) {
		t.Fatalf("legacy string work_id expected fault.Invalid, got %v", err)
	}

	// Verify sync job state was NOT mutated by any attack.
	showRes, err := call(api.OpNodeSyncShow, "admin", &api.NodeSyncShowParams{ID: jobID})
	if err != nil {
		t.Fatal(err)
	}
	if got := showRes.(api.NodeSyncJob); got.Phase != string(dn.PhasePrepared) || got.PayloadSHA256 != "" || got.Error != "" {
		t.Fatalf("sync job should remain untouched after forged reports, got phase=%q err=%q", got.Phase, got.Error)
	}

	// Legitimate owner Node A submits extract report with its lease ID -> succeeds.
	realPayload := `{"settings":{"k":"v"}}`
	if _, err := hub.SessionCall(ctx, nodeA, api.OpNodeWorkReport, &api.NodeWorkReportParams{
		NodeID:        nodeA,
		WorkID:        extractLeaseID,
		OK:            true,
		PayloadJSON:   realPayload,
		PayloadSHA256: sha256hex.Sum([]byte(realPayload)),
	}); err != nil {
		t.Fatalf("legitimate extract report by nodeA failed: %v", err)
	}

	// Node B heartbeats and receives the opaque apply WorkLease.
	hbB, err := hub.SessionCall(ctx, nodeB, api.OpNodeHeartbeat, &api.NodeHeartbeatParams{NodeID: nodeB})
	if err != nil {
		t.Fatal(err)
	}
	workB := hbB.(api.NodeHeartbeatResult).Work
	if len(workB) != 1 || workB[0].Kind != string(dn.WorkSyncApply) {
		t.Fatalf("expected 1 apply work item for nodeB, got %+v", workB)
	}
	applyLeaseID := workB[0].ID

	// Attack 4: Node A tries to forge Node B's apply report.
	_, err = hub.SessionCall(ctx, nodeA, api.OpNodeWorkReport, &api.NodeWorkReportParams{
		NodeID: nodeA,
		WorkID: applyLeaseID,
		OK:     false,
		Error:  "forged apply failure",
	})
	if !errors.Is(err, fault.Denied) {
		t.Fatalf("forged apply report by nodeA expected fault.Denied, got %v", err)
	}

	// Legitimate owner Node B submits apply report -> job succeeds.
	if _, err := hub.SessionCall(ctx, nodeB, api.OpNodeWorkReport, &api.NodeWorkReportParams{
		NodeID: nodeB,
		WorkID: applyLeaseID,
		OK:     true,
	}); err != nil {
		t.Fatalf("legitimate apply report by nodeB failed: %v", err)
	}
	finalRes, err := call(api.OpNodeSyncShow, "admin", &api.NodeSyncShowParams{ID: jobID})
	if err != nil {
		t.Fatal(err)
	}
	if got := finalRes.(api.NodeSyncJob); got.Phase != string(dn.PhaseSucceeded) {
		t.Fatalf("expected succeeded after legitimate owner reports, got %+v", got)
	}
}
