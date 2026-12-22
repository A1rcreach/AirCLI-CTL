package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"reflect"
	"sync"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
)

// gate is a stand-in admission for the serving logic below (mutual TLS
// has its own test in cmd/airctl): a connection is admitted when its
// first byte is 'k', with the certificate named by the second byte; a
// certificate in revoked fails the recheck.
type gate struct{ revoked *sync.Map }

func (gate) Admit(_ context.Context, c net.Conn) (net.Conn, RemotePeer, error) {
	b := make([]byte, 2)
	if _, err := io.ReadFull(c, b); err != nil || b[0] != 'k' {
		return nil, RemotePeer{}, errors.New("not admitted")
	}
	return c, RemotePeer{Serial: string(b[1:]), CommonName: "airctl-remote-r1"}, nil
}

func (g gate) Recheck(_ context.Context, p RemotePeer) error {
	if _, ok := g.revoked.Load(p.Serial); ok {
		return errors.New("revoked")
	}
	return nil
}

// The remote CLI entry: after its admission a request without a token
// runs anonymously on remote-cli (login), one with a token runs as its
// session's account, and a request naming another channel or an acting
// user is refused.
func TestRemoteEntry(t *testing.T) {
	var seen []module.Caller
	revoked := &sync.Map{}
	r := &Remote{Admission: gate{revoked: revoked}, NewID: func() string { return "rid" }, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Bearer: func(_ context.Context, token, delegate, via string) (module.Caller, error) {
			if token != "good" {
				return module.Caller{}, api.ErrorText(api.CodeDenied, api.Detail("err.detail.identity.session_invalid"), "the session is not valid")
			}
			return module.Caller{User: "alice", Delegate: delegate, Via: via}, nil
		},
		Dispatch: func(_ context.Context, c module.Caller, _ string, req api.Request, send func(api.Response) bool) {
			seen = append(seen, c)
			send(api.Response{ID: req.ID, OK: true, Result: json.RawMessage("{}")})
		}}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go r.Serve(context.Background(), l)

	roundTrip := func(c net.Conn, req any) api.Response {
		t.Helper()
		if err := api.WriteFrame(c, req); err != nil {
			t.Fatal(err)
		}
		raw, err := api.ReadFrame(c)
		if err != nil {
			t.Fatal(err)
		}
		var resp api.Response
		if err := json.Unmarshal(raw, &resp); err != nil {
			t.Fatal(err)
		}
		return resp
	}
	dial := func(first string) net.Conn {
		t.Helper()
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		if _, err := c.Write([]byte(first)); err != nil {
			t.Fatal(err)
		}
		return c
	}

	// a connection that is not admitted gets one refusal and closes
	bad := dial("x1")
	raw, err := api.ReadFrame(bad)
	if err != nil {
		t.Fatal(err)
	}
	var refusal api.Response
	_ = json.Unmarshal(raw, &refusal)
	if refusal.Error == nil || refusal.Error.Code != api.CodeDenied {
		t.Fatalf("wrong proof: %+v", refusal)
	}
	if _, err := api.ReadFrame(bad); err == nil {
		t.Fatal("connection stays open after a refused admission")
	}

	c := dial("k1")
	if resp := roundTrip(c, api.Request{ID: "1", Op: api.OpIdentityLogin, Via: ViaRemote}); !resp.OK {
		t.Fatalf("login request: %+v", resp)
	}
	if resp := roundTrip(c, api.Request{ID: "2", Op: api.OpIdentityWhoami, Via: ViaRemote, Token: "good"}); !resp.OK {
		t.Fatalf("session request: %+v", resp)
	}
	if resp := roundTrip(c, api.Request{ID: "3", Op: api.OpIdentityWhoami, Via: ViaRemote, Token: "stale"}); resp.Error == nil || resp.Error.Code != api.CodeDenied {
		t.Fatalf("stale session: %+v", resp)
	}
	want := []module.Caller{{Delegate: did.RemoteCLI, Via: ViaRemote}, {User: "alice", Delegate: did.RemoteCLI, Via: ViaRemote}}
	if len(seen) != 2 || !reflect.DeepEqual(seen, want) {
		t.Fatalf("callers: %+v", seen)
	}
	if resp := roundTrip(c, api.Request{ID: "4", Op: api.OpIdentityWhoami, Via: "web"}); resp.Error == nil || resp.Error.Code != api.CodeInvalid {
		t.Fatalf("other channel: %+v", resp)
	}
	if _, err := api.ReadFrame(c); err == nil {
		t.Fatal("connection stays open after an invalid request")
	}

	// a certificate revoked while its connection is open: the next
	// request is refused and the connection closes; another certificate
	// is unaffected
	c2, c3 := dial("k2"), dial("k3")
	if resp := roundTrip(c2, api.Request{ID: "5", Op: api.OpIdentityLogin, Via: ViaRemote}); !resp.OK {
		t.Fatalf("before the revocation: %+v", resp)
	}
	revoked.Store("2", true)
	if resp := roundTrip(c2, api.Request{ID: "6", Op: api.OpIdentityLogin, Via: ViaRemote}); resp.Error == nil || resp.Error.Code != api.CodeDenied || resp.ID != "6" {
		t.Fatalf("after the revocation: %+v", resp)
	}
	if _, err := api.ReadFrame(c2); err == nil {
		t.Fatal("connection stays open after its certificate was revoked")
	}
	if resp := roundTrip(c3, api.Request{ID: "7", Op: api.OpIdentityLogin, Via: ViaRemote}); !resp.OK {
		t.Fatalf("another certificate: %+v", resp)
	}
}
