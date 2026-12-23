package e2e_test

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/daemon"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/wait"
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
	wait.Eventually(t, "invalid audit recorded", func() bool {
		for _, a := range w.ExecAudit("root", api.AuditQuery{Limit: 20}) {
			if a.Decision == "invalid" {
				return true
			}
		}
		return false
	})
}

func TestDaemonHangUpEndsEventsWait(t *testing.T) {
	t.Parallel()
	w := startRealPeerWorld(t)
	// RealPeer resolves as CTLService → connection limit is MaxDelegate.
	fetch, _ := json.Marshal(api.EventsFetchParams{Since: 1 << 40, WaitMs: 20000})
	var conns []net.Conn
	for i := 0; i < daemon.MaxDelegate; i++ {
		c, err := net.Dial("unix", w.Sock())
		if err != nil {
			t.Fatal(err)
		}
		if err := api.WriteFrame(c, api.Request{ID: "f", Op: api.OpEventsFetch, Params: fetch}); err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	t.Cleanup(func() {
		for _, c := range conns {
			_ = c.Close()
		}
	})
	// Do not probe with an extra dial: a successful health probe steals a slot
	// and can make a still-admitting events.fetch get Denied instead of holding.
	// Observe "waits entered" by every conn still blocking on read (replaces Sleep).
	wait.EventuallyWithin(t, "events.fetch waits entered", 5*time.Second, func() bool {
		for _, c := range conns {
			_ = c.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
			_, err := c.Read(make([]byte, 1))
			_ = c.SetReadDeadline(time.Time{})
			if err == nil {
				return false
			}
			var netErr net.Error
			if !errors.As(err, &netErr) || !netErr.Timeout() {
				return false
			}
		}
		return true
	})
	for _, c := range conns {
		_ = c.Close()
	}
	wait.EventuallyWithin(t, "slots freed after hang-up", 5*time.Second, func() bool {
		c, err := net.Dial("unix", w.Sock())
		if err != nil {
			return false
		}
		defer c.Close()
		r, err := daemonRoundTrip(t, c, daemonHealthReq("after"))
		return err == nil && r.OK
	})
}
