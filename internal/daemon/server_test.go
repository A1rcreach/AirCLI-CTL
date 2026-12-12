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
// the caller: the test process's uid stands for the CTL service.
func start(t *testing.T) *world.World {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("as root the test process is local root, not the CTL service")
	}
	return world.NewWith(t, world.Options{RealPeer: true, MaxPerUID: 4})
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
	return api.Request{ID: id, Op: api.OpSystemHealth, Params: json.RawMessage(`{}`)}
}

func lastAudit(t *testing.T, w *world.World) api.AuditRecord {
	t.Helper()
	var recs []api.AuditRecord
	w.Must("root", api.OpAuditExecList, api.AuditExecListParams{Limit: 1}, &recs)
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
	// the daemon audited the request as the CTL service, with the
	// kernel's uid and pid of this process
	var recs []api.AuditRecord
	if err := w.Daemon(api.OpAuditExecList, api.AuditExecListParams{Limit: 20}, &recs); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range recs {
		if a.Op == string(api.OpSystemHealth) && a.User == "ctl-service" && a.UID == uint32(os.Getuid()) && a.PID == int32(os.Getpid()) {
			found = true
		}
	}
	if !found {
		t.Fatalf("no audit record of the peer: %+v", recs)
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

// The CTL service's link may hold more connections than MaxPerUID (it
// carries every account's requests).
func TestCTLLinkConnectionAllowance(t *testing.T) {
	w := start(t)
	for i := 0; i < 6; i++ {
		if r, err := roundTrip(t, dial(t, w), whoami("x")); err != nil || !r.OK {
			t.Fatalf("conn %d: %+v %v", i, r, err)
		}
	}
}
