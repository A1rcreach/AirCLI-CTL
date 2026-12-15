package daemon_test

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/daemon"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
)

// Transport tests run the real server with the kernel peer credential as
// the caller: the test process's uid stands for the control service.
func start(t *testing.T) *world.World {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("as root the test process is local root, not the control service")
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
	recs := w.ExecAudit("root", api.AuditQuery{Limit: 1})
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
	// the host agent audited the request as the control service, with the
	// kernel's uid and pid of this process
	var recs api.AuditExecListResult
	if err := w.Daemon(api.OpAuditExecList, api.AuditQuery{Limit: 20}, &recs); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range recs.Records {
		if a.Op == string(api.OpSystemHealth) && a.Account == "control-service" && a.UID == uint32(os.Getuid()) && a.PID == int32(os.Getpid()) {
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

// The control service's link may hold more connections than MaxPerUID (it
// carries every account's requests).
func TestCTLLinkConnectionAllowance(t *testing.T) {
	w := start(t)
	for i := 0; i < 6; i++ {
		if r, err := roundTrip(t, dial(t, w), whoami("x")); err != nil || !r.OK {
			t.Fatalf("conn %d: %+v %v", i, r, err)
		}
	}
}

// A peer that hangs up during a long wait (events.fetch) gives its
// connection slot back at once, not when the wait ends: the control service
// restarting many times in a row is not refused for its dead connections.
func TestHangUpEndsWait(t *testing.T) {
	w := start(t)
	fetch, _ := json.Marshal(api.EventsFetchParams{Since: 1 << 40, WaitMs: 20000})
	var conns []net.Conn
	for i := 0; i < daemon.MaxDelegate; i++ {
		c := dial(t, w)
		if err := api.WriteFrame(c, api.Request{ID: "f", Op: api.OpEventsFetch, Params: fetch}); err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	time.Sleep(200 * time.Millisecond) // every fetch is waiting
	for _, c := range conns {
		c.Close()
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		r, err := roundTrip(t, dial(t, w), whoami("after"))
		if err == nil && r.OK {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the slots of hung-up waits are still taken: %+v %v", r, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
