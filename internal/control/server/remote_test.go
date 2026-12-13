package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/keyring"
)

// The remote CLI entry: the first frame must prove the link key; then a
// request without a token runs anonymously on cli-remote (login), one
// with a token runs as its session's account, and a request naming
// another channel or an acting user is refused.
func TestRemoteEntry(t *testing.T) {
	path := t.TempDir() + "/remote.key"
	k := keyring.Key{Version: 1, Secret: bytes.Repeat([]byte{'r'}, 32)}
	if err := keyring.Write(path, k, os.Getuid(), os.Getgid(), 0o640); err != nil {
		t.Fatal(err)
	}
	ring, err := keyring.Open(path, keyring.Policy{UID: uint32(os.Getuid()), GID: int64(os.Getgid()), Mode: 0o640}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	var seen []module.Caller
	adm := HelloAdmission{Keys: ring, Now: time.Now}
	r := &Remote{Admission: adm, NewID: func() string { return "rid" }, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Bearer: func(_ context.Context, token, delegate, via string) (module.Caller, error) {
			if token != "good" {
				return module.Caller{}, api.Errorf(api.CodeDenied, "the session is not valid")
			}
			return module.Caller{User: "alice", Delegate: delegate, Via: via}, nil
		},
		Dispatch: func(_ context.Context, c module.Caller, _ string, req api.Request, send func(api.Response) bool) {
			seen = append(seen, c)
			send(api.Response{ID: req.ID, OK: true, Result: json.RawMessage("{}")})
		}}
	l, err := ListenRemote("127.0.0.1:0", adm)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go r.Serve(context.Background(), l)
	if _, err := ListenRemote("0.0.0.0:0", adm); err == nil {
		t.Fatal("a non-loopback listener was accepted")
	}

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
	dial := func(proof string) net.Conn {
		t.Helper()
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		if err := api.WriteFrame(c, api.LinkHello{Version: 1, Proof: proof}); err != nil {
			t.Fatal(err)
		}
		return c
	}

	// a wrong proof gets one refusal and the connection closes
	bad := dial(keyring.Proof(keyring.Key{Version: 1, Secret: bytes.Repeat([]byte{'x'}, 32)}))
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

	c := dial(keyring.Proof(k))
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
}
