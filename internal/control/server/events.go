package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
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

// events serves GET /api/events via the shared serveSSE engine.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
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
	req := api.Request{
		ID:       "1",
		Op:       api.OpSystemEvents,
		Params:   params,
		Contract: r.URL.Query().Get("contract"),
		NodeID:   r.URL.Query().Get("node"),
	}
	serveSSE[api.Event](s, w, r, req, func(raw json.RawMessage) ([]Frame[api.Event], bool) {
		var es []api.Event
		if err := json.Unmarshal(raw, &es); err != nil {
			return nil, false
		}
		if len(es) == 0 {
			return nil, true
		}
		frames := make([]Frame[api.Event], 0, len(es))
		for _, e := range es {
			f := DataFrame(e)
			f.ID = strconv.FormatInt(e.Seq, 10)
			frames = append(frames, f)
		}
		return frames, true
	})
}
