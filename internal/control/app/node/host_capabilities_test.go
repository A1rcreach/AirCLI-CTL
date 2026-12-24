package node_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	nodemod "github.com/A1rcreach/AirCLI-CTL/internal/control/app/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/hostcap"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/nodekit"
)

type stubHostCaps struct {
	snap hostcap.Snapshot
	err  error
}

func (s stubHostCaps) NodeHostCapabilities(context.Context) (hostcap.Snapshot, error) {
	return s.snap, s.err
}

func TestHostCapabilitiesReportCachedOnDirectory(t *testing.T) {
	hubStore := nodekit.NewStore()
	idgen := ids.Random{Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}
	hub := &nodemod.Module{Env: module.Env{IDs: idgen, Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}, Store: hubStore}
	call := nodekit.Caller(t, hub)
	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{}); err != nil {
		t.Fatal(err)
	}
	tok, _ := call(api.OpNodeTokenCreate, "admin", &api.NodeTokenCreateParams{Kind: "reusable", Uses: 3})
	edgeID := joinNode(t, call, idgen, tok.(api.NodeTokenCreateResult).Token, "edge-caps")

	edge := &nodemod.Module{
		Env: hub.Env, Store: nodekit.NewStore(),
		HostCapabilities: stubHostCaps{snap: hostcap.Snapshot{Capabilities: []hostcap.Capability{
			{Kind: runtimes.Systemd, State: hostcap.StateReady, Version: "256"},
			{Kind: runtimes.Docker, State: hostcap.StateStopped, Flavor: "docker"},
			{Kind: runtimes.Kube, State: hostcap.StateNotInstalled},
		}}},
	}
	enrollSpokeAs(t, hub, edge, edgeID)
	if err := driveNode(t, hub, edge, edgeID); err != nil {
		t.Fatal(err)
	}

	var asOf int64
	var raw string
	_ = hubStore.Read(context.Background(), func(r port.NodeRepo) error {
		n, ok, err := r.NodeGet(edgeID)
		if err != nil || !ok {
			t.Fatalf("node get: ok=%v err=%v", ok, err)
		}
		asOf = n.HostCapabilitiesAsOf
		raw = n.HostCapabilitiesJSON
		return nil
	})
	if asOf == 0 || raw == "" {
		t.Fatalf("expected cached host capabilities, asOf=%d raw=%q", asOf, raw)
	}
	snap, err := nodemod.DecodeHostCapabilitiesJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	docker, ok := hostcap.OfKind(snap, runtimes.Docker)
	if !ok || docker.State != hostcap.StateStopped {
		t.Fatalf("docker capability: ok=%v %+v", ok, docker)
	}
	if err := hostcap.RequireReady(snap, runtimes.Systemd); err != nil {
		t.Fatalf("systemd should be ready: %v", err)
	}
	if err := hostcap.RequireReady(snap, runtimes.Docker); err == nil {
		t.Fatal("docker stopped must fail RequireReady")
	}

	list, err := call(api.OpNodeList, "admin", &api.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, n := range list.(api.NodeListResult).Nodes {
		if n.ID != edgeID {
			continue
		}
		found = true
		if n.HostCapabilitiesAsOf == 0 {
			t.Fatalf("list projection missing asOf")
		}
		if len(n.HostCapabilities) != 3 {
			t.Fatalf("want 3 host capabilities, got %+v", n.HostCapabilities)
		}
		break
	}
	if !found {
		t.Fatal("edge node missing from list")
	}
}

func TestPushHostCapabilitiesIgnoresGenerationFailure(t *testing.T) {
	hubStore := nodekit.NewStore()
	idgen := ids.Random{Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}
	hub := &nodemod.Module{Env: module.Env{IDs: idgen, Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}, Store: hubStore}
	call := nodekit.Caller(t, hub)
	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{}); err != nil {
		t.Fatal(err)
	}
	tok, _ := call(api.OpNodeTokenCreate, "admin", &api.NodeTokenCreateParams{Kind: "reusable", Uses: 3})
	edgeID := joinNode(t, call, idgen, tok.(api.NodeTokenCreateResult).Token, "edge-caps-fail")
	edge := &nodemod.Module{
		Env: hub.Env, Store: nodekit.NewStore(),
		HostCapabilities: stubHostCaps{err: errors.New("probe failed")},
	}
	enrollSpokeAs(t, hub, edge, edgeID)
	if err := driveNode(t, hub, edge, edgeID); err != nil {
		t.Fatalf("heartbeat must succeed when host capability generation fails: %v", err)
	}
}

func TestSnapshotFromRuntimeListProjectsProbe(t *testing.T) {
	snap := nodemod.SnapshotFromRuntimeList(api.RuntimeListResult{Runtimes: map[string]api.RuntimeStatus{
		runtimes.Systemd: {State: hostcap.StateReady, Version: "255"},
		runtimes.Docker:  {State: hostcap.StateReady, Flavor: "podman", Endpoint: "unix:///run/podman.sock"},
	}})
	if len(snap.Capabilities) != 3 {
		t.Fatalf("want all table host capabilities, got %+v", snap.Capabilities)
	}
	kube, ok := hostcap.OfKind(snap, runtimes.Kube)
	if !ok || kube.State != hostcap.StateNotInstalled {
		t.Fatalf("missing kube must project as not_installed: %+v", kube)
	}
	if _, err := json.Marshal(snap); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeListHostCapabilitiesNilList(t *testing.T) {
	var s nodemod.RuntimeListHostCapabilities
	_, err := s.NodeHostCapabilities(context.Background())
	if err == nil {
		t.Fatal("nil List must fail closed, not return an empty snapshot")
	}
}

func TestLocalNodeViewMarksCapabilitiesStaleOnProbeFailure(t *testing.T) {
	idgen := ids.Random{Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}
	hub := &nodemod.Module{
		Env:              module.Env{IDs: idgen, Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}},
		Store:            nodekit.NewStore(),
		HostCapabilities: stubHostCaps{err: errors.New("probe failed")},
	}
	call := nodekit.Caller(t, hub)
	got, err := call(api.OpNodeShow, "admin", &api.NodeShowParams{ID: dn.LocalNodeID})
	if err != nil {
		t.Fatal(err)
	}
	info := got.(api.NodeShowResult).Node
	if !info.HostCapabilitiesStale {
		t.Fatalf("probe failure must mark host_capabilities_stale, got %+v", info)
	}
	if len(info.HostCapabilities) != 0 {
		t.Fatalf("probe failure must not invent capabilities, got %+v", info.HostCapabilities)
	}
	if info.HostCapabilitiesAsOf != 0 {
		t.Fatalf("failed observation must leave as_of=0, got %d", info.HostCapabilitiesAsOf)
	}
}

func TestEncodeHostCapabilitiesRequiresSource(t *testing.T) {
	idgen := ids.Random{Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}
	hub := &nodemod.Module{
		Env:   module.Env{IDs: idgen, Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}},
		Store: nodekit.NewStore(),
		// HostCapabilities intentionally unset: must not look like a fresh empty probe.
	}
	call := nodekit.Caller(t, hub)
	got, err := call(api.OpNodeShow, "admin", &api.NodeShowParams{ID: dn.LocalNodeID})
	if err != nil {
		t.Fatal(err)
	}
	info := got.(api.NodeShowResult).Node
	if !info.HostCapabilitiesStale {
		t.Fatalf("unwired host capabilities source must mark stale, got %+v", info)
	}
	if len(info.HostCapabilities) != 0 || info.HostCapabilitiesAsOf != 0 {
		t.Fatalf("unwired source must not invent a fresh observation: %+v", info)
	}
}
