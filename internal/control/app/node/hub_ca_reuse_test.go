package node_test

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	nodemod "github.com/A1rcreach/AirCLI-CTL/internal/control/app/node"
	ctlserver "github.com/A1rcreach/AirCLI-CTL/internal/control/server"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

// Disabling the hub stops serving; re-enabling keeps the platform CA, so a
// node that joined before reconnects with its original certificate and keeps
// its directory id.
func TestHubReenableKeepsPlatformCAAndJoinedNode(t *testing.T) {
	clk := fixedClock{t: time.Now()}
	idgen := ids.Random{Clock: clk}
	hub := &nodemod.Module{Env: module.Env{Clock: clk, IDs: idgen}, Store: newMem()}
	call := hubCaller(t, hub)
	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{Listen: "127.0.0.1:0"}); err != nil {
		t.Fatal(err)
	}
	before := mustHubStatus(t, call)
	localBefore := before.NodeID
	tok, err := call(api.OpNodeTokenCreate, "admin", &api.NodeTokenCreateParams{Kind: "once"})
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(idReader{idgen})
	if err != nil {
		t.Fatal(err)
	}
	join, err := call(api.OpNodeJoin, "", &api.NodeJoinParams{Token: tok.(api.NodeTokenCreateResult).Token, Name: "edge", PublicKey: hex.EncodeToString(pub)})
	if err != nil {
		t.Fatal(err)
	}
	jr := join.(api.NodeJoinResult)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ns := &ctlserver.NodeSession{Module: hub, LoadMaterial: func(context.Context) (string, string, string, error) {
		var ca, cert, key string
		err := hub.Store.Read(context.Background(), func(r nodemod.Repo) error {
			st, err := r.HubGet()
			ca, cert, key = st.CACertPEM, st.HubServerCertPEM, st.HubServerKeyPEM
			return err
		})
		return ca, cert, key, err
	}}
	go ns.Serve(ctx, ln)

	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	heartbeatOriginal := func() error {
		c, err := ctlserver.DialNodeSession(ctx, ln.Addr().String(), jr.CACertPEM, jr.NodeCertPEM, keyPEM)
		if err != nil {
			return err
		}
		peer := &ctlserver.TLSSessionPeer{Conn: c, NextID: func() string { return ids.Random{Clock: clk}.New() }}
		defer peer.Close()
		_, err = peer.Heartbeat(ctx, api.NodeHeartbeatParams{NodeID: jr.NodeID})
		return err
	}
	if err := heartbeatOriginal(); err != nil {
		t.Fatal(err)
	}

	if _, err := call(api.OpNodeHubDisable, "admin", &api.Empty{}); err != nil {
		t.Fatal(err)
	}
	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{Listen: "127.0.0.1:0"}); err != nil {
		t.Fatal(err)
	}
	after := mustHubStatus(t, call)
	if after.Mode != "on" {
		t.Fatalf("want hub on got %+v", after)
	}
	if before.CAFingerprint == "" || after.CAFingerprint != before.CAFingerprint {
		t.Fatalf("CA fingerprint changed: %s -> %s", before.CAFingerprint, after.CAFingerprint)
	}
	if after.NodeID == "" || after.NodeID == localBefore {
		t.Fatalf("local hub node gets a fresh id: before %s after %s", localBefore, after.NodeID)
	}

	if err := heartbeatOriginal(); err != nil {
		t.Fatalf("joined node must reconnect with its original certificate: %v", err)
	}
	list, err := call(api.OpNodeList, "admin", &api.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	var edge, local bool
	for _, n := range list.(api.NodeListResult).Nodes {
		if n.ID == jr.NodeID {
			edge = true
			if n.Status != "online" {
				t.Fatalf("edge %+v", n)
			}
		}
		if n.ID == after.NodeID {
			local = true
		}
	}
	if !edge || !local {
		t.Fatalf("want edge %s and local %s in directory got %+v", jr.NodeID, after.NodeID, list)
	}
}
