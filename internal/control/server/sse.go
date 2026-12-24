package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
)

// serveSSE runs a control-plane streaming operation as Server-Sent Events with
// shared keep-alive heartbeats, periodic bearer re-verification, deadline
// clearing, and pre-open JSON error responses.
func (s *Server) serveSSE(w http.ResponseWriter, r *http.Request, req api.Request, format func(raw json.RawMessage) ([]byte, bool)) {
	token, via := credential(r)
	caller, ok := s.caller(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	rc := http.NewResponseController(w)
	var mu sync.Mutex
	open := false
	write := func(b []byte) bool {
		mu.Lock()
		defer mu.Unlock()
		if _, err := w.Write(b); err != nil {
			return false
		}
		return rc.Flush() == nil
	}

	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	every := s.KeepAlive
	if every <= 0 {
		every = DefaultKeepAlive
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if _, err := s.Bearer(ctx, token, did.CTLService, via); err != nil {
					cancel()
					return
				}
				mu.Lock()
				started := open
				mu.Unlock()
				if started && !write([]byte(": keep-alive\n\n")) {
					cancel()
					return
				}
			}
		}
	}()

	var refused *api.Error
	var rid string
	s.Dispatch(ctx, caller, s.NewID(), req, func(resp api.Response) bool {
		if resp.OK && !resp.More {
			// The terminal response of a stream (more:false) only ends it; SSE
			// ends by closing. Its result is the handler's end value (a zero
			// snapshot for node.telemetry.stream), not a frame to deliver.
			return true
		}
		if resp.Error != nil {
			mu.Lock()
			if !open {
				refused, rid = resp.Error, resp.RequestID
			}
			mu.Unlock()
			return false
		}
		mu.Lock()
		if !open {
			_ = rc.SetWriteDeadline(time.Time{})
			h := w.Header()
			h.Set("Content-Type", "text/event-stream")
			h.Set("X-Accel-Buffering", "no")
			w.WriteHeader(http.StatusOK)
			open = true
		}
		mu.Unlock()
		payload, ok := format(resp.Result)
		if !ok {
			return false
		}
		return write(payload)
	})
	cancel()
	wg.Wait()
	if refused != nil {
		var err error = refused
		if rid != "" {
			err = fmt.Errorf("%w (request %s)", refused, rid)
		}
		status, code, msg, id := mapError(err)
		s.fail(w, r, status, code, msg, id)
	}
}
