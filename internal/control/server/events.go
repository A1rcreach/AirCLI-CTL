package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
)

// EventsPath is the console's push channel: the merged event stream
// (system.events, follow) as server-sent events. One stream, no second
// mechanism: the console follows exactly what airctl events --follow
// follows, authorized and audited by the same dispatcher.
const EventsPath = "/api/events"

// EventsReplay bounds the events a reconnect is sent from its
// Last-Event-ID on (the stream's own limit); a console that missed more
// reloads what it shows.
const EventsReplay = 1000

// DefaultKeepAlive is how often an idle stream sends a comment, so that
// proxies keep it open.
const DefaultKeepAlive = 25 * time.Second

// events serves GET /api/events: text/event-stream, one message per event
// (id: its seq, data: the api.Event as JSON). EventSource cannot set
// headers, so the contract fingerprint comes as ?contract=; a reconnect's
// Last-Event-ID (else ?since=) resumes after that seq, a fresh stream
// starts with the next event. Errors before the stream opens answer as
// the usual JSON envelope.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	token, via := credential(r)
	caller, ok := s.caller(w, r)
	if !ok {
		return
	}
	from := r.Header.Get("Last-Event-ID")
	if from == "" {
		from = r.URL.Query().Get("since")
	}
	var since int64
	if from != "" {
		n, err := strconv.ParseInt(from, 10, 64)
		if err != nil || n < 0 {
			s.fail(w, r, http.StatusBadRequest, api.CodeInvalid, api.Detail("err.detail.http.bad_since"), "")
			return
		}
		since = n
	}
	p := api.EventsParams{Since: since, Follow: true}
	if since > 0 {
		p.Limit = EventsReplay
	}
	params, _ := json.Marshal(p)
	req := api.Request{ID: "1", Op: api.OpSystemEvents, Params: params, Contract: r.URL.Query().Get("contract"), NodeID: r.URL.Query().Get("node")}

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
			_ = rc.SetWriteDeadline(time.Time{}) // a stream outlives any server write timeout
			h := w.Header()
			h.Set("Content-Type", "text/event-stream")
			h.Set("X-Accel-Buffering", "no")
			w.WriteHeader(http.StatusOK)
			open = true
		}
		mu.Unlock()
		var es []api.Event
		if err := json.Unmarshal(resp.Result, &es); err != nil {
			return false
		}
		if len(es) == 0 {
			return write([]byte(": open\n\n"))
		}
		for _, e := range es {
			b, _ := json.Marshal(e)
			if !write([]byte(fmt.Sprintf("id: %d\ndata: %s\n\n", e.Seq, b))) {
				return false
			}
		}
		return true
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
