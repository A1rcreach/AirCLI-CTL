package e2e_test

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

func startRealPeerWorld(t *testing.T) *world.World {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("as root the test process is local root, not the control service")
	}
	return world.NewWith(t, world.Options{RealPeer: true, MaxPerUID: 4})
}

func dialDaemon(t *testing.T, w *world.World) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", w.Sock())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func daemonRoundTrip(t *testing.T, c net.Conn, req any) (api.Response, error) {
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

func daemonHealthReq(id string) api.Request {
	return api.Request{ID: id, Op: api.OpSystemHealth, Params: json.RawMessage(`{}`)}
}

// SEC-D3 (e2e): kernel peer credential is audited as the control service with
// the process's UID and PID.
func TestDaemonPeerCredentialAudited(t *testing.T) {
	t.Parallel()
	w := startRealPeerWorld(t)
	r, err := daemonRoundTrip(t, dialDaemon(t, w), daemonHealthReq("1"))
	if err != nil || !r.OK || r.ID != "1" {
		t.Fatalf("%+v %v", r, err)
	}
	var recs api.AuditExecListResult
	if err := w.Daemon(api.OpAuditExecList, api.AuditQuery{Limit: 20}, &recs); err != nil {
		t.Fatal(err)
	}
	for _, a := range recs.Records {
		if a.Op == string(api.OpSystemHealth) && a.Account == "control-service" && a.UID == uint32(os.Getuid()) && a.PID == int32(os.Getpid()) {
			return
		}
	}
	t.Fatalf("no audit record of the peer: %+v", recs)
}

// An unknown envelope field returns CodeInvalid and closes the connection.
func TestDaemonBadEnvelopeClosesConnection(t *testing.T) {
	t.Parallel()
	w := startRealPeerWorld(t)
	c := dialDaemon(t, w)
	r, err := daemonRoundTrip(t, c, map[string]any{"id": "2", "op": "identity.whoami", "params": map[string]any{}, "user": "root"})
	if err != nil || r.OK || r.Error.Code != api.CodeInvalid {
		t.Fatalf("envelope: %+v %v", r, err)
	}
	if _, err := daemonRoundTrip(t, c, daemonHealthReq("3")); err == nil {
		t.Fatal("connection should be closed")
	}
}

func TestDaemonOversizeFrameAudited(t *testing.T) {
	t.Parallel()
	w := startRealPeerWorld(t)
	c := dialDaemon(t, w)
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], 64<<20)
	_, _ = c.Write(hdr[:])
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection should be closed")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		recs := w.ExecAudit("root", api.AuditQuery{Limit: 20})
		for _, a := range recs {
			if a.Decision == "invalid" {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no invalid audit among %+v", recs)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDaemonHangUpEndsEventsWait(t *testing.T) {
	t.Parallel()
	w := startRealPeerWorld(t)
	fetch, _ := json.Marshal(api.EventsFetchParams{Since: 1 << 40, WaitMs: 20000})
	var conns []net.Conn
	for i := 0; i < daemon.MaxDelegate; i++ {
		c := dialDaemon(t, w)
		if err := api.WriteFrame(c, api.Request{ID: "f", Op: api.OpEventsFetch, Params: fetch}); err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	time.Sleep(100 * time.Millisecond)
	for _, c := range conns {
		c.Close()
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		r, err := daemonRoundTrip(t, dialDaemon(t, w), daemonHealthReq("after"))
		if err == nil && r.OK {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the slots of hung-up waits are still taken: %+v %v", r, err)
		}
		time.Sleep(25 * time.Millisecond)
	}
}
