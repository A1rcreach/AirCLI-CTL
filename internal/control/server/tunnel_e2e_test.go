package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	nodemod "github.com/A1rcreach/AirCLI-CTL/internal/control/app/node"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/nodekit"
)

type memArchives struct {
	staged map[string][]byte
}

func (a *memArchives) ReadArchive(_ context.Context, service, archive string) ([]byte, error) {
	return a.staged[service+"/"+archive], nil
}
func (a *memArchives) StageRestore(_ context.Context, service, archive string, data []byte, _ []dn.RestoreRemap, _ string) error {
	if a.staged == nil {
		a.staged = map[string][]byte{}
	}
	a.staged[service+"/"+archive] = append([]byte(nil), data...)
	return nil
}
func (a *memArchives) StageRestoreChunk(context.Context, string, string, int, int, []byte, []dn.RestoreRemap, string, string) error {
	return nil
}
func (a *memArchives) AbortStagedRestore(context.Context, string, string) error { return nil }

func TestMuxTunnelOpRPCRoutingBlobAndRevokeKick(t *testing.T) {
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
	join, err := call(api.OpNodeJoin, "", &api.NodeJoinParams{Token: tok.(api.NodeTokenCreateResult).Token, Name: "spoke-1", PublicKey: hex.EncodeToString(pub)})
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

	peer, err := DialNodeMux(ctx, ln.Addr().String(), jr.CACertPEM, jr.NodeCertPEM, keyPEM, func() string { return idgen.New() })
	if err != nil {
		t.Fatalf("DialNodeMux: %v", err)
	}
	defer peer.Close()

	// Spoke handles inbound Hub->Spoke streams (StreamOpRPC, StreamBlob).
	arch := &memArchives{}
	spoke := &nodemod.Module{
		Env:      module.Env{Clock: clk, IDs: idgen},
		Store:    nodekit.NewStore(),
		Archives: arch,
		LocalOp: func(_ context.Context, req api.Request, _ func(api.Response) bool) api.Response {
			b, _ := json.Marshal(map[string]string{"op": string(req.Op), "via": "spoke"})
			return api.Response{ID: req.ID, OK: true, Result: b}
		},
	}
	go func() {
		_ = peer.AcceptInbound(ctx, func(kind byte, st net.Conn) {
			go spoke.HandleInboundStream(ctx, kind, st)
		})
	}()

	welcome, err := peer.Hello(ctx, nodemod.ControlHello{NodeID: jr.NodeID, Capabilities: []string{"docker"}})
	if err != nil {
		t.Fatalf("Hello: %v", err)
	}
	if welcome.CertRenewNeeded {
		t.Fatal("freshly issued 30-day cert should not need renewal")
	}

	// Wait briefly for Hub's TunnelRegistry to register the session.
	router := hub.Router()
	var resp api.Response
	for range 50 {
		resp = router.ForwardOp(ctx, jr.NodeID, api.Request{ID: "rpc1", Op: api.OpServiceList}, nil)
		if resp.OK {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !resp.OK {
		t.Fatalf("ForwardOp failed: %+v", resp.Error)
	}

	// Test end-to-end StreamBlob transfer (stage_restore + SHA-256 verification).
	payload := bytes.Repeat([]byte("airctl-blob-stream-"), 1024)
	ack, err := router.TransferBlob(ctx, jr.NodeID, nodemod.BlobHeader{
		Op:            "stage_restore",
		JobID:         "job-1",
		Service:       "web",
		Archive:       "snap.tar.zst",
		Size:          int64(len(payload)),
		ContentSHA256: sha256hex.Sum(payload),
		Remaps:        []dn.RestoreRemap{{RunAsUser: "ops", RunAsGroup: "ops"}},
	}, bytes.NewReader(payload))
	if err != nil || !ack.OK {
		t.Fatalf("TransferBlob: ack=%+v err=%v", ack, err)
	}
	if !bytes.Equal(arch.staged["web/snap.tar.zst"], payload) {
		t.Fatal("staged archive bytes mismatch")
	}

	// Revoking the node must immediately kick the active yamux tunnel.
	if _, err := call(api.OpNodeRevoke, "admin", &api.NodeRevokeParams{ID: jr.NodeID}); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	kicked := router.ForwardOp(ctx, jr.NodeID, api.Request{ID: "rpc2", Op: api.OpServiceList}, nil)
	if kicked.OK || kicked.Error == nil || kicked.Error.Code != api.CodeUnavailable {
		t.Fatalf("expected unavailable after revoke kick, got %+v", kicked)
	}
}
