package server

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	nodemod "github.com/A1rcreach/AirCLI-CTL/internal/control/app/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/nodekit"
)

func TestBootstrapJoinPinsCAFingerprint(t *testing.T) {
	clk := fixedClock{t: time.Now()}
	idgen := ids.Random{Clock: clk}
	hub := &nodemod.Module{Env: module.Env{Clock: clk, IDs: idgen}, Store: nodekit.NewStore()}
	call := nodekit.Caller(t, hub)
	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{Listen: "127.0.0.1:0"}); err != nil {
		t.Fatal(err)
	}
	st, err := call(api.OpNodeHubStatus, "admin", &api.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	caFP := st.(api.NodeHubStatusResult).CAFingerprint
	if caFP == "" {
		t.Fatal("expected CA fingerprint from hub status")
	}
	tok, err := call(api.OpNodeTokenCreate, "admin", &api.NodeTokenCreateParams{Kind: "once"})
	if err != nil {
		t.Fatal(err)
	}
	secret := tok.(api.NodeTokenCreateResult).Token
	tokenID := tok.(api.NodeTokenCreateResult).ID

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
	endpoint := ln.Addr().String()

	pub, _, err := ed25519.GenerateKey(nodekit.Entropy{IDs: idgen})
	if err != nil {
		t.Fatal(err)
	}
	joinParams := api.NodeJoinParams{Token: secret, Name: "edge", PublicKey: hex.EncodeToString(pub)}

	tokenUses := func() int {
		t.Helper()
		listed, err := call(api.OpNodeTokenList, "admin", &api.Empty{})
		if err != nil {
			t.Fatal(err)
		}
		for _, tk := range listed.(api.NodeTokenListResult).Tokens {
			if tk.ID == tokenID {
				return tk.UsesLeft
			}
		}
		t.Fatal("token missing")
		return -1
	}

	if _, err := BootstrapJoin(ctx, endpoint, strings.Repeat("0", 64), joinParams); err == nil {
		t.Fatal("expected fingerprint mismatch to fail")
	}
	if got := tokenUses(); got != 1 {
		t.Fatalf("token uses after bad fingerprint: %d (token must not have been sent)", got)
	}

	if _, err := BootstrapJoin(ctx, endpoint, "", joinParams); err == nil {
		t.Fatal("expected empty fingerprint to fail")
	}
	if got := tokenUses(); got != 1 {
		t.Fatalf("token uses after empty fingerprint: %d", got)
	}

	join, err := BootstrapJoin(ctx, endpoint, caFP, joinParams)
	if err != nil {
		t.Fatalf("correct fingerprint: %v", err)
	}
	if join.NodeID == "" || join.CACertPEM == "" || join.NodeCertPEM == "" {
		t.Fatalf("incomplete join result: %+v", join)
	}
	if got := tokenUses(); got != 0 {
		t.Fatalf("token uses after successful join: %d", got)
	}

	pub2, _, err := ed25519.GenerateKey(nodekit.Entropy{IDs: idgen})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BootstrapJoin(ctx, endpoint, caFP, api.NodeJoinParams{
		Token: secret, Name: "other", PublicKey: hex.EncodeToString(pub2),
	}); err == nil {
		t.Fatal("expected once token to be spent after successful join")
	}
}

func TestEnrollKeepsAdminHubEndpoint(t *testing.T) {
	clk := fixedClock{t: time.Now()}
	idgen := ids.Random{Clock: clk}
	spoke := &nodemod.Module{Env: module.Env{Clock: clk, IDs: idgen}, Store: nodekit.NewStore()}
	spoke.EnrollDial = func(ctx context.Context, hubEndpoint, caFP string, p api.NodeJoinParams) (api.NodeJoinResult, error) {
		if caFP == "" {
			t.Fatal("dialer received empty fingerprint")
		}
		if hubEndpoint != "127.0.0.1:9443" {
			t.Fatalf("hub endpoint %q", hubEndpoint)
		}
		return api.NodeJoinResult{
			NodeID: "n1", CACertPEM: "ca", NodeCertPEM: "cert",
			HubEndpoint:  "attacker.example:1",
			HeartbeatSec: 30, OfflineSec: 90,
		}, nil
	}
	call := nodekit.Caller(t, spoke)
	res, err := call(api.OpNodeEnroll, "", &api.NodeEnrollParams{
		HubEndpoint: "127.0.0.1:9443", CAFingerprint: "abc", Token: "t", Name: "edge",
	})
	if err != nil {
		t.Fatal(err)
	}
	got := res.(api.NodeEnrollResult)
	if got.HubEndpoint != "127.0.0.1:9443" {
		t.Fatalf("enroll result hub %q", got.HubEndpoint)
	}
	err = spoke.Store.Read(context.Background(), func(r nodemod.Repo) error {
		st, err := r.HubGet()
		if err != nil {
			return err
		}
		if st.HubEndpoint != "127.0.0.1:9443" {
			t.Fatalf("stored hub endpoint %q", st.HubEndpoint)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestEnrollRequiresCAFingerprint(t *testing.T) {
	spoke := &nodemod.Module{Env: module.Env{Clock: fixedClock{t: time.Now()}, IDs: ids.Random{Clock: fixedClock{t: time.Now()}}}, Store: nodekit.NewStore()}
	spoke.EnrollDial = func(context.Context, string, string, api.NodeJoinParams) (api.NodeJoinResult, error) {
		t.Fatal("dialer must not be called without fingerprint")
		return api.NodeJoinResult{}, nil
	}
	call := nodekit.Caller(t, spoke)
	if _, err := call(api.OpNodeEnroll, "", &api.NodeEnrollParams{
		HubEndpoint: "127.0.0.1:1", Token: "t", Name: "edge",
	}); err == nil {
		t.Fatal("expected missing ca_fingerprint to fail")
	}
}
