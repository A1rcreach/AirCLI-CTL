package daemon_test

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
)

// Transport tests run the real server with the kernel peer credential as
// the caller (uid of the test process, an account in the fake database).
func start(t *testing.T) *world.World {
	t.Helper()
	w := world.NewWith(t, world.Options{RealPeer: true, MaxPerUID: 4})
	if _, err := w.Accounts.UserByUID(uint32(os.Getuid())); err != nil {
		t.Skipf("uid %d has no fake account", os.Getuid())
	}
	return w
}

func dial(t *testing.T, w *world.World) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", w.Sock())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func roundTrip(t *testing.T, c net.Conn, req any) (api.Response, error) {
	t.Helper()
	if err := api.WriteFrame(c, req); err != nil {
		return api.Response{}, err
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	raw, err := api.ReadFrame(c)
	if err != nil {
		return api.Response{}, err
	}
	var r api.Response
	return r, json.Unmarshal(raw, &r)
}

func whoami(id string) api.Request {
	return api.Request{ID: id, Op: api.OpIdentityWhoami, Params: json.RawMessage(`{}`)}
}

func lastAudit(t *testing.T, w *world.World) api.AuditRecord {
	t.Helper()
	var recs []api.AuditRecord
	w.Must("root", api.OpAuditList, api.AuditListParams{Limit: 1}, &recs)
	if len(recs) == 0 {
		t.Fatal("no audit")
	}
	return recs[0]
}

// SEC-D3 (unit): identity is the kernel peer credential, not anything in the request.
func TestPeerCredentialIsIdentity(t *testing.T) {
	w := start(t)
	r, err := roundTrip(t, dial(t, w), whoami("1"))
	if err != nil || !r.OK || r.ID != "1" {
		t.Fatalf("%+v %v", r, err)
	}
	var who api.WhoamiResult
	_ = json.Unmarshal(r.Result, &who)
	if who.UID != uint32(os.Getuid()) {
		t.Fatalf("whoami %+v", who)
	}
	var recs []api.AuditRecord
	if os.Getuid() == 0 {
		w.Must("root", api.OpAuditList, api.AuditListParams{Limit: 1}, &recs)
		if a := recs[0]; a.UID != 0 || a.PID != int32(os.Getpid()) {
			t.Fatalf("audit %+v", a)
		}
	}
}

// An unknown envelope field closes the connection.
func TestBadEnvelopeClosesConnection(t *testing.T) {
	w := start(t)
	c := dial(t, w)
	r, err := roundTrip(t, c, map[string]any{"id": "2", "op": "identity.whoami", "params": map[string]any{}, "user": "root"})
	if err != nil || r.OK || r.Error.Code != api.CodeInvalid {
		t.Fatalf("envelope: %+v %v", r, err)
	}
	if _, err := roundTrip(t, c, whoami("3")); err == nil {
		t.Fatal("connection should be closed")
	}
}

func TestOversizeFrameClosesConnection(t *testing.T) {
	w := start(t)
	c := dial(t, w)
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], 64<<20)
	_, _ = c.Write(hdr[:])
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection should be closed")
	}
	time.Sleep(50 * time.Millisecond)
	if os.Getuid() != 0 {
		return
	}
	if a := lastAudit(t, w); a.Decision != "invalid" {
		t.Fatalf("audit %+v", a)
	}
}

func TestPerUIDConnectionLimit(t *testing.T) {
	w := start(t)
	for i := 0; i < 4; i++ {
		if r, err := roundTrip(t, dial(t, w), whoami("x")); err != nil || !r.OK {
			t.Fatalf("conn %d: %+v %v", i, r, err)
		}
	}
	if r, err := roundTrip(t, dial(t, w), whoami("x")); err == nil && r.OK {
		t.Fatal("5th connection should be refused")
	}
}
