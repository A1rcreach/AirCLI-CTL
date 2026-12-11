package daemon

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/auditlog"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/kit"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/ports"
	"github.com/A1rcreach/AirCLI-CTL/internal/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/store"
)

type nopAnchor struct{ seq int64 }

func (a *nopAnchor) Write(seq int64, _ string) error { a.seq = seq; return nil }

type fixture struct {
	sock  string
	db    *store.DB
	audit *auditlog.Module
	admin bool
}

func start(t *testing.T, admin bool) *fixture {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "airctl.db"))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{sock: filepath.Join(dir, "api.sock"), db: db, admin: admin}
	f.audit = &auditlog.Module{Store: db, Anchor: &nopAnchor{}, Log: slog.Default()}
	h := kit.Merge(f.audit.Handlers(), kit.Handlers{
		api.OpWhoami: func(c *kit.Call) (any, error) {
			return api.WhoamiResult{UID: c.P.UID, User: c.P.User, Role: c.P.Role()}, nil
		},
		api.OpEvents: func(c *kit.Call) (any, error) {
			for i := 1; i <= 3; i++ {
				if err := c.Emit([]api.Event{{Seq: int64(i)}}); err != nil {
					return nil, err
				}
			}
			return []api.Event{}, nil
		},
		api.OpServiceStart: func(c *kit.Call) (any, error) { panic("boom") },
	})
	s := &Server{Store: db, Handlers: h, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), MaxPerUID: 4,
		Resolve: func(_ context.Context, uid, gid uint32, pid int32) (authz.Principal, error) {
			return authz.Principal{UID: uid, GID: gid, PID: pid, User: "tester", Admin: f.admin}, nil
		}}
	l, err := Listen(f.sock, 0o666)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = s.Serve(ctx, l); close(done) }()
	t.Cleanup(func() { cancel(); <-done; db.Close() })
	return f
}

func dial(t *testing.T, f *fixture) *apiclient.Client {
	c, err := apiclient.Dial(f.sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func code(err error) api.Code {
	var ae *api.Error
	if errors.As(err, &ae) {
		return ae.Code
	}
	return ""
}

func lastAudit(t *testing.T, f *fixture) audit.Entry {
	var es []audit.Entry
	if err := f.db.Read(context.Background(), func(tx ports.Tx) error {
		var err error
		es, err = tx.ListAudit(1)
		return err
	}); err != nil || len(es) == 0 {
		t.Fatalf("no audit: %v", err)
	}
	return es[0]
}

// SEC-D3 (unit): identity is the kernel peer credential, not anything in the request.
func TestPeerCredentialIsIdentity(t *testing.T) {
	f := start(t, false)
	var r api.WhoamiResult
	if err := dial(t, f).Call(api.OpWhoami, nil, &r); err != nil {
		t.Fatal(err)
	}
	if r.UID != uint32(os.Getuid()) || r.Role != "anyone" {
		t.Fatalf("got %+v", r)
	}
	if a := lastAudit(t, f); a.Decision != "allow" || a.UID != uint32(os.Getuid()) || a.PID != int32(os.Getpid()) {
		t.Fatalf("audit %+v", a)
	}
}

// SEC-C1b (unit): unknown fields such as confirm_root/uid are rejected.
func TestUnknownFieldsRejected(t *testing.T) {
	f := start(t, true)
	c := dial(t, f)
	resp, err := c.Raw(map[string]any{"v": 1, "id": "1", "op": "system.whoami", "params": map[string]any{"uid": 0, "confirm_root": true}})
	if err != nil || resp.OK || resp.Error.Code != api.CodeInvalid {
		t.Fatalf("resp %+v err %v", resp, err)
	}
	if a := lastAudit(t, f); a.Decision != "invalid" {
		t.Fatalf("audit %+v", a)
	}
	// unknown envelope field closes the connection
	resp, err = c.Raw(map[string]any{"v": 1, "id": "2", "op": "system.whoami", "params": map[string]any{}, "user": "root"})
	if err != nil || resp.OK || resp.Error.Code != api.CodeInvalid {
		t.Fatalf("envelope: %+v %v", resp, err)
	}
}

func TestUnknownOpVersionAndDeny(t *testing.T) {
	f := start(t, false)
	c := dial(t, f)
	if err := c.Call("system.shell", nil, nil); code(err) != api.CodeInvalid {
		t.Fatalf("unknown op: %v", err)
	}
	resp, err := c.Raw(api.Request{V: 2, ID: "x", Op: api.OpWhoami, Params: json.RawMessage(`{}`)})
	if err != nil || resp.Error == nil || resp.Error.Code != api.CodeInvalid {
		t.Fatalf("version: %+v %v", resp, err)
	}
	// Admin-only op as non-admin: DENIED and audited as deny.
	if err := c.Call(api.OpAuditVerify, nil, nil); code(err) != api.CodeDenied {
		t.Fatalf("deny: %v", err)
	}
	if a := lastAudit(t, f); a.Decision != "deny" || a.Op != string(api.OpAuditVerify) {
		t.Fatalf("audit %+v", a)
	}
}

func TestOversizeFrameClosesConnection(t *testing.T) {
	f := start(t, false)
	conn, err := net.Dial("unix", f.sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], 64<<20)
	conn.Write(hdr[:])
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection should be closed")
	}
	time.Sleep(50 * time.Millisecond)
	if a := lastAudit(t, f); a.Decision != "invalid" {
		t.Fatalf("audit %+v", a)
	}
}

func TestStreamAndPanicIsolation(t *testing.T) {
	f := start(t, true)
	c := dial(t, f)
	n := 0
	err := c.Stream(api.OpEvents, api.EventsParams{Follow: true}, func(raw json.RawMessage, more bool) error {
		if more {
			n++
		}
		return nil
	})
	if err != nil || n != 3 {
		t.Fatalf("stream n=%d err=%v", n, err)
	}
	if err := c.Call(api.OpServiceStart, api.NameParams{Name: "x"}, nil); code(err) != api.CodeInternal {
		t.Fatalf("panic: %v", err)
	}
	// connection still usable
	if err := c.Call(api.OpWhoami, nil, nil); err != nil {
		t.Fatal(err)
	}
}

func TestPerUIDConnectionLimit(t *testing.T) {
	f := start(t, false)
	var held []*apiclient.Client
	for i := 0; i < 4; i++ {
		c := dial(t, f)
		if err := c.Call(api.OpWhoami, nil, nil); err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	c := dial(t, f)
	if err := c.Call(api.OpWhoami, nil, nil); err == nil {
		t.Fatal("5th connection should be refused")
	}
	_ = held
}

// SEC-AUD (unit): tampering with any audit row is detected.
func TestAuditChainTamperDetected(t *testing.T) {
	f := start(t, true)
	c := dial(t, f)
	for i := 0; i < 5; i++ {
		_ = c.Call(api.OpWhoami, nil, nil)
	}
	var v api.AuditVerifyResult
	if err := c.Call(api.OpAuditVerify, nil, &v); err != nil || !v.OK {
		t.Fatalf("verify %+v %v", v, err)
	}
	if err := f.db.Exec(`UPDATE audit SET user='mallory' WHERE seq=3`); err != nil {
		t.Fatal(err)
	}
	if err := c.Call(api.OpAuditVerify, nil, &v); err != nil || v.OK || v.BadSeq != 3 {
		t.Fatalf("tamper not detected: %+v %v", v, err)
	}
	var r api.OpResult
	if err := c.Call(api.OpAuditAnchor, nil, &r); err != nil {
		t.Fatal(err)
	}
}
