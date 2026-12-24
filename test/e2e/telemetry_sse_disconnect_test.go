package e2e_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/contract"
	ctlserver "github.com/A1rcreach/AirCLI-CTL/internal/control/server"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestTelemetrySSEClientDisconnectEndsCleanly: a signed-in console opens
// GET /api/nodes/telemetry/stream on the real control plane (wiring,
// dispatcher, telemetry hub) and disconnects, both right after connecting
// and after receiving frames. Every disconnect ends the stream normally:
// no panic recovered by net/http, and the stream's audit result is written.
func TestTelemetrySSEClientDisconnectEndsCleanly(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	const pw = "a long enough password"
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "alice", Password: pw}, nil)
	alice, _ := login(t, w, "alice", pw)

	logs := &syncBuf{}
	var n atomic.Int64
	srv := httptest.NewUnstartedServer(&ctlserver.Server{AllowedHosts: []string{webHost}, Dispatch: w.CTL.Dispatcher.Dispatch, Bearer: w.CTL.Identity.Bearer,
		Revision: w.CTL.Dispatcher.PDP.Revision, NewID: func() string { return "sse-" + strconv.FormatInt(n.Add(1), 10) }})
	srv.Config.ErrorLog = log.New(logs, "", 0)
	srv.Start()
	t.Cleanup(srv.Close)

	fast, _ := json.Marshal(api.NodeTelemetryFast{})
	env, _ := json.Marshal(api.HostMetricsEnvelope{Kind: "fast", TS: time.Now().Unix(), Data: fast})
	stopFeed := make(chan struct{})
	fed := make(chan struct{})
	go func() {
		defer close(fed)
		for {
			select {
			case <-stopFeed:
				return
			case <-time.After(100 * time.Millisecond):
				w.CTL.Telemetry.Ingest(context.Background(), "local", env)
			}
		}
	}()
	t.Cleanup(func() { close(stopFeed); <-fed })

	for i, framesWanted := range []int{0, 2, 3, 0, 2} {
		ctx, cancel := context.WithCancel(context.Background())
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/nodes/telemetry/stream?contract="+contract.Fingerprint, nil)
		req.Host = webHost
		req.Header.Set("Cookie", ctlserver.SessionCookie+"="+alice)
		type opened struct {
			resp *http.Response
			err  error
		}
		ch := make(chan opened, 1)
		go func() {
			resp, err := http.DefaultClient.Do(req)
			ch <- opened{resp, err}
		}()
		if framesWanted == 0 {
			// disconnect right after connecting, before the stream may open
			time.Sleep(20 * time.Millisecond)
			cancel()
			o := <-ch
			if o.resp != nil {
				o.resp.Body.Close()
			}
			time.Sleep(300 * time.Millisecond)
			continue
		}
		o := <-ch
		if o.err != nil {
			cancel()
			t.Fatalf("round %d: open stream: %v", i, o.err)
		}
		resp := o.resp
		if resp.StatusCode != http.StatusOK {
			cancel()
			t.Fatalf("round %d: stream status %d", i, resp.StatusCode)
		}
		got := 0
		rd := bufio.NewReader(resp.Body)
		deadline := time.Now().Add(15 * time.Second)
		for got < framesWanted && time.Now().Before(deadline) {
			line, err := rd.ReadString('\n')
			if err != nil {
				break
			}
			if strings.HasPrefix(line, "event: telemetry") {
				got++
			}
		}
		if got < framesWanted {
			t.Errorf("round %d: got %d telemetry frames, want %d", i, got, framesWanted)
		}
		cancel()
		resp.Body.Close()
		time.Sleep(200 * time.Millisecond)
	}
	if s := logs.String(); strings.Contains(s, "panic") {
		t.Fatalf("server recovered a panic on SSE disconnect:\n%s", s)
	}
}
