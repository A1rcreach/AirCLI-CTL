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
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	ctlaudit "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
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
// dispatcher, telemetry hub) and disconnects, both right after entering
// Dispatch and after receiving frames. Every disconnect ends the stream
// normally: no panic recovered by net/http, and exactly one audit.Result
// record is persisted for each SSE request.
func TestTelemetrySSEClientDisconnectEndsCleanly(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	const pw = "a long enough password"
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "alice", Password: pw}, nil)
	alice, _ := login(t, w, "alice", pw)

	logs := &syncBuf{}
	var n atomic.Int64
	entered := make(chan string, 16)
	exited := make(chan string, 16)
	dispatch := func(ctx context.Context, caller module.Caller, requestID string, req api.Request, send func(api.Response) bool) {
		entered <- requestID
		defer func() { exited <- requestID }()
		w.CTL.Dispatcher.Dispatch(ctx, caller, requestID, req, send)
	}

	srv := httptest.NewUnstartedServer(&ctlserver.Server{
		AllowedHosts: []string{webHost},
		Dispatch:     dispatch,
		Bearer:       w.CTL.Identity.Bearer,
		Revision:     w.CTL.Dispatcher.PDP.Revision,
		NewID:        func() string { return "sse-" + strconv.FormatInt(n.Add(1), 10) },
	})
	srv.Config.ErrorLog = log.New(logs, "", 0)
	srv.Start()
	t.Cleanup(srv.Close)

	fast, _ := json.Marshal(api.NodeTelemetryFast{})
	env, _ := json.Marshal(api.HostMetricsEnvelope{Kind: "fast", TS: time.Now().Unix(), Data: fast})
	stopFeed := make(chan struct{})
	fed := make(chan struct{})
	go func() {
		defer close(fed)
		tick := time.NewTicker(40 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stopFeed:
				return
			case <-tick.C:
				w.CTL.Telemetry.Ingest(context.Background(), "local", env)
			}
		}
	}()
	t.Cleanup(func() { close(stopFeed); <-fed })

	waitID := func(ch <-chan string, label string) string {
		t.Helper()
		select {
		case id := <-ch:
			return id
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for %s", label)
			return ""
		}
	}

	var reqIDs []string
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

		reqID := waitID(entered, "dispatch enter")
		reqIDs = append(reqIDs, reqID)

		o := <-ch
		if o.err != nil {
			cancel()
			t.Fatalf("round %d: open stream: %v", i, o.err)
		}
		resp := o.resp
		if resp.StatusCode != http.StatusOK {
			cancel()
			resp.Body.Close()
			t.Fatalf("round %d: stream status %d", i, resp.StatusCode)
		}
		if framesWanted == 0 {
			// Disconnect immediately after the SSE stream is established (0 frames read).
			cancel()
			resp.Body.Close()
			if doneID := waitID(exited, "dispatch exit"); doneID != reqID {
				t.Fatalf("round %d: exited %q, want %q", i, doneID, reqID)
			}
			continue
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
		if doneID := waitID(exited, "dispatch exit"); doneID != reqID {
			t.Fatalf("round %d: exited %q, want %q", i, doneID, reqID)
		}
	}

	if s := logs.String(); strings.Contains(s, "panic") {
		t.Fatalf("server recovered a panic on SSE disconnect:\n%s", s)
	}

	// Assert exactly one audit.Result record was persisted for every SSE request.
	resultCount := map[string]int{}
	for _, r := range w.CTLAudit() {
		if r.Op == string(api.OpNodeTelemetryStream) && r.Phase == ctlaudit.Result {
			resultCount[r.RequestID]++
		}
	}
	for _, id := range reqIDs {
		if resultCount[id] != 1 {
			t.Fatalf("SSE request %q audit.Result count = %d, want 1", id, resultCount[id])
		}
	}
}
