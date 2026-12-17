package server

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
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/nodekit"
)

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time { return c.t }

func TestSessionTLSHeartbeatAndReconnect(t *testing.T) {
	clk := fixedClock{t: time.Now()}
	idgen := ids.Random{Clock: clk}
	hub := &nodemod.Module{Env: module.Env{Clock: clk, IDs: idgen}, Store: nodekit.NewStore()}
	call := nodekit.Caller(t, hub)
	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{Listen: "127.0.0.1:0"}); err != nil {
		t.Fatal(err)
	}
	tok, err := call(api.OpNodeTokenCreate, "admin", &api.NodeTokenCreateParams{Kind: "once"})
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(nodekit.Entropy{IDs: idgen})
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
	ns := &NodeSession{Module: hub, LoadMaterial: func(context.Context) (string, string, string, error) {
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

	dial := func() *TLSSessionPeer {
		c, err := DialNodeSession(ctx, ln.Addr().String(), jr.CACertPEM, jr.NodeCertPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		return &TLSSessionPeer{Conn: c, NextID: func() string { return ids.Random{Clock: clk}.New() }}
	}

	peer := dial()
	hb, err := peer.Heartbeat(ctx, api.NodeHeartbeatParams{NodeID: jr.NodeID, Capabilities: []string{"tls"}})
	if err != nil {
		t.Fatal(err)
	}
	if hb.OfflineSec <= 0 {
		t.Fatalf("%+v", hb)
	}
	_ = peer.Close()

	// Reconnect after drop
	peer2 := dial()
	defer peer2.Close()
	if _, err := peer2.Heartbeat(ctx, api.NodeHeartbeatParams{NodeID: jr.NodeID}); err != nil {
		t.Fatal(err)
	}
	list, err := call(api.OpNodeList, "admin", &api.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	if list.(api.NodeListResult).Nodes[0].Status != "online" {
		t.Fatalf("%+v", list)
	}
}
