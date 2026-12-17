package node_test

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	nodemod "github.com/A1rcreach/AirCLI-CTL/internal/control/app/node"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/platsign"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/nodekit"
)

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time { return c.t }

func TestHubJoinDesired(t *testing.T) {
	clk := fixedClock{t: time.Unix(1_700_000_000, 0)}
	idgen := ids.Random{Clock: clk}
	store := nodekit.NewStore()
	mod := &nodemod.Module{Env: module.Env{Clock: clk, IDs: idgen}, Store: store}

	call := func(op api.Op, user string, params any) (any, error) {
		var h module.Handler
		for _, d := range mod.Ops() {
			if d.Op == op {
				h = d.Handler
				break
			}
		}
		if h == nil {
			t.Fatalf("no handler %s", op)
		}
		return h(&module.Call{Ctx: context.Background(), Caller: module.Caller{User: user}, Params: params})
	}

	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{}); err != nil {
		t.Fatal(err)
	}
	st, err := call(api.OpNodeHubStatus, "admin", &api.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	if st.(api.NodeHubStatusResult).Mode != "on" {
		t.Fatalf("mode %v", st)
	}

	tokRes, err := call(api.OpNodeTokenCreate, "admin", &api.NodeTokenCreateParams{Kind: "once", Label: "edge"})
	if err != nil {
		t.Fatal(err)
	}
	secret := tokRes.(api.NodeTokenCreateResult).Token

	pub, _, err := ed25519.GenerateKey(nodekit.Entropy{IDs: idgen})
	if err != nil {
		t.Fatal(err)
	}
	joinRes, err := call(api.OpNodeJoin, "", &api.NodeJoinParams{Token: secret, Name: "edge-1", PublicKey: hex.EncodeToString(pub), Labels: map[string]string{"role": "edge"}})
	if err != nil {
		t.Fatal(err)
	}
	nodeID := joinRes.(api.NodeJoinResult).NodeID
	if nodeID == "" || joinRes.(api.NodeJoinResult).NodeCertPEM == "" {
		t.Fatalf("join result %+v", joinRes)
	}

	if _, err := call(api.OpNodeHeartbeat, "", &api.NodeHeartbeatParams{NodeID: nodeID, Capabilities: []string{"systemd"}}); err != nil {
		t.Fatal(err)
	}
	list, err := call(api.OpNodeList, "admin", &api.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	nodes := list.(api.NodeListResult).Nodes
	var edge *api.NodeInfo
	for i := range nodes {
		if nodes[i].ID == nodeID {
			edge = &nodes[i]
			break
		}
	}
	if edge == nil || edge.Status != "online" || len(nodes) < 2 {
		t.Fatalf("nodes %+v (want hub localhost + edge online)", nodes)
	}

	sub, err := call(api.OpNodeDesiredSubmit, "admin", &api.NodeDesiredSubmitParams{NodeID: nodeID, IntentsJSON: "[]"})
	if err != nil {
		t.Fatal(err)
	}
	env := sub.(api.NodeDesiredSubmitResult).Envelope
	if env.Generation != 1 || env.Signature == "" {
		t.Fatalf("envelope %+v", env)
	}
	var priv []byte
	var ok bool
	if err := store.Read(context.Background(), func(r port.NodeRepo) error {
		var err error
		priv, _, ok, err = r.PlatformKeyGet()
		return err
	}); err != nil || !ok {
		t.Fatal(err, ok)
	}
	pubKey, err := platsign.PublicFromPrivate(ed25519.PrivateKey(priv))
	if err != nil {
		t.Fatal(err)
	}
	de := dn.DesiredEnvelope{NodeID: env.NodeID, Generation: env.Generation, IssuedAt: env.IssuedAt, ExpiresAt: env.ExpiresAt, IntentsJSON: env.IntentsJSON, Signature: env.Signature}
	if err := platsign.Verify(pubKey, dn.CanonicalUnsigned(de), env.Signature); err != nil {
		t.Fatal(err)
	}

	got, err := call(api.OpNodeDesiredGet, "", &api.NodeDesiredGetParams{NodeID: nodeID})
	if err != nil {
		t.Fatal(err)
	}
	if !got.(api.NodeDesiredGetResult).Present {
		t.Fatal("expected present")
	}
	if _, err := call(api.OpNodeDesiredAck, "", &api.NodeDesiredAckParams{NodeID: nodeID, Generation: 1, OK: true}); err != nil {
		t.Fatal(err)
	}

	sync, err := call(api.OpNodeSyncCreate, "admin", &api.NodeSyncCreateParams{
		Targets: []string{nodeID},
		Objects: []api.NodeSyncObjectRef{{Kind: "role_template", Name: "member"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if sync.(api.NodeSyncCreateResult).Job.Phase != "prepared" {
		t.Fatalf("sync %+v", sync)
	}

	tok2, err := call(api.OpNodeTokenCreate, "admin", &api.NodeTokenCreateParams{Kind: "once"})
	if err != nil {
		t.Fatal(err)
	}
	pub2, _, _ := ed25519.GenerateKey(nodekit.Entropy{IDs: idgen})
	join2, err := call(api.OpNodeJoin, "", &api.NodeJoinParams{Token: tok2.(api.NodeTokenCreateResult).Token, Name: "edge-2", PublicKey: hex.EncodeToString(pub2)})
	if err != nil {
		t.Fatal(err)
	}
	target := join2.(api.NodeJoinResult).NodeID
	if _, err := call(api.OpNodeRestoreCreate, "admin", &api.NodeRestoreCreateParams{
		SourceNodeID: nodeID, TargetNodeID: target, ServiceName: "web", Archive: "web-1.tgz",
		ContentSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}); err == nil {
		t.Fatal("expected restore without remaps to fail")
	}
	rest, err := call(api.OpNodeRestoreCreate, "admin", &api.NodeRestoreCreateParams{
		SourceNodeID: nodeID, TargetNodeID: target, ServiceName: "web", Archive: "web-1.tgz",
		ContentSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Remaps:        []api.NodeRestoreRemap{{RunAsUser: "app", RunAsGroup: "app"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rest.(api.NodeRestoreCreateResult).Job.Phase != "prepared" {
		t.Fatalf("restore %+v", rest)
	}
}
