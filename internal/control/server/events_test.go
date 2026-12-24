package server

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/contract"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
)

// GET /api/events streams system.events (follow) as server-sent events:
// one message per event with its seq as id, the contract from the query,
// a reconnect resuming after Last-Event-ID; the stream ends when the
// console goes away.
func TestEventsStream(t *testing.T) {
	var mu sync.Mutex
	var got []api.Request
	var callers []module.Caller
	ended := make(chan struct{}, 1)
	s := &Server{AllowedHosts: []string{"ctl.example"}, Bearer: bearer, NewID: func() string { return "r1" }, KeepAlive: 20 * time.Millisecond,
		Dispatch: func(ctx context.Context, c module.Caller, _ string, req api.Request, send func(api.Response) bool) {
			mu.Lock()
			got, callers = append(got, req), append(callers, c)
			mu.Unlock()
			batch := func(es ...api.Event) bool {
				b, _ := json.Marshal(es)
				return send(api.Response{ID: req.ID, OK: true, More: true, Result: b})
			}
			if batch() && batch(api.Event{Seq: 7, Kind: api.EventServicePhaseChanged, Subject: "web", Data: "{}"}, api.Event{Seq: 8, Kind: "service.drifted", Subject: "web"}) {
				<-ctx.Done()
			}
			ended <- struct{}{}
		}}
	srv := httptest.NewServer(s)
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+EventsPath+"?contract=fp1&node=spoke-1", nil)
	req.Host = "ctl.example"
	req.Header.Set("Cookie", SessionCookie+"=t")
	req.Header.Set("Last-Event-ID", "5")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("status %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	rd := bufio.NewReader(resp.Body)
	var lines []string
	for len(lines) < 4 {
		l, err := rd.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if l = strings.TrimRight(l, "\n"); l != "" && !strings.HasPrefix(l, ":") {
			lines = append(lines, l)
		}
	}
	if lines[0] != "id: 7" || !strings.HasPrefix(lines[1], "data: {") || !strings.Contains(lines[1], api.EventServicePhaseChanged) || lines[2] != "id: 8" {
		t.Fatalf("frames %q", lines)
	}
	// idle: keep-alive comments
	sawPing := false
	for range 10 {
		l, err := rd.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(l, ": keep-alive") {
			sawPing = true
			break
		}
	}
	if !sawPing {
		t.Error("no keep-alive on an idle stream")
	}
	resp.Body.Close()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the stream did not end when the console went away")
	}
	mu.Lock()
	defer mu.Unlock()
	var p api.EventsParams
	if len(got) != 1 || got[0].Op != api.OpSystemEvents || got[0].Contract != "fp1" || got[0].NodeID != "spoke-1" || json.Unmarshal(got[0].Params, &p) != nil ||
		p != (api.EventsParams{Since: 5, Limit: EventsReplay, Follow: true}) || callers[0].Via != Via || callers[0].User != "acct:t" {
		t.Fatalf("dispatched %+v %+v (params %+v)", got, callers, p)
	}
}

// A stream refused before it opens answers as the JSON envelope, with
// the code; no token, no stream; a bad Last-Event-ID is invalid.
func TestEventsRefused(t *testing.T) {
	s, d := newServer()
	d.err = api.ErrorText(api.CodeContract, api.Detail("err.detail.contract"), "contract mismatch: x")
	w := do(s, http.MethodGet, EventsPath, "", map[string]string{"Cookie": SessionCookie + "=t"})
	if code, _ := envelopeError(t, w); w.Code != http.StatusConflict || code != string(api.CodeContract) {
		t.Fatalf("refused stream %d %s", w.Code, w.Body)
	}
	if w := do(s, http.MethodGet, EventsPath, "", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("no token %d", w.Code)
	}
	w = do(s, http.MethodGet, EventsPath+"?since=x", "", map[string]string{"Cookie": SessionCookie + "=t"})
	if code, _ := envelopeError(t, w); w.Code != http.StatusBadRequest || code != string(api.CodeInvalid) {
		t.Fatalf("bad since %d %s", w.Code, w.Body)
	}
}

func envelopeError(t *testing.T, w *httptest.ResponseRecorder) (code, key string) {
	t.Helper()
	var env struct {
		Error struct {
			Code string `json:"code"`
			Text struct {
				Key string `json:"key"`
			} `json:"text"`
		} `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("envelope %s: %v", w.Body, err)
	}
	return env.Error.Code, env.Error.Text.Key
}

// The error envelope carries the stable code apart from the catalog text: an
// API error's own, AIR-INTERNAL without the diagnostic, and a code for the
// server's own refusals.
func TestErrorEnvelopeCode(t *testing.T) {
	s, d := newServer()
	cookie := map[string]string{"Cookie": SessionCookie + "=t"}
	d.err = api.ErrorText(api.CodeContract, api.Detail("err.detail.contract"), "contract mismatch: x")
	w := do(s, http.MethodGet, "/api/session", "", cookie)
	if code, key := envelopeError(t, w); code != "AIR-CONTRACT" || key != "err.detail.contract" || strings.Contains(w.Body.String(), "mismatch") {
		t.Errorf("contract: %q %q %s", code, key, w.Body)
	}
	d.err = api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), "secret detail")
	w = do(s, http.MethodGet, "/api/session", "", cookie)
	if code, key := envelopeError(t, w); code != "AIR-INTERNAL" || key != "err.detail.internal" || strings.Contains(w.Body.String(), "secret") {
		t.Errorf("internal: %q %q %s", code, key, w.Body)
	}
	d.err = nil
	for _, c := range []struct {
		method, path string
		code         api.Code
	}{{http.MethodGet, "/api/session", api.CodeDenied}, {http.MethodPost, "/api/op/nope.op", api.CodeNotFound}, {http.MethodGet, "/api/nope", api.CodeNotFound}} {
		var h map[string]string
		if c.path != "/api/session" {
			h = cookie
		}
		if code, _ := envelopeError(t, do(s, c.method, c.path, "{}", h)); code != string(c.code) {
			t.Errorf("%s %s: %q", c.method, c.path, code)
		}
	}
}

// GET /api/contract is cacheable by its fingerprint: ETag names it, a
// matching If-None-Match answers 304 without a body, another one the
// whole contract.
func TestContractETag(t *testing.T) {
	s, _ := newServer()
	w := do(s, http.MethodGet, "/api/contract", "", nil)
	if w.Code != 200 || w.Header().Get("ETag") != "\""+contract.Fingerprint+"\"" || w.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("first answer %d etag %q cache %q", w.Code, w.Header().Get("ETag"), w.Header().Get("Cache-Control"))
	}
	for _, inm := range []string{"\"" + contract.Fingerprint + "\"", "W/\"" + contract.Fingerprint + "\"", "\"old\", \"" + contract.Fingerprint + "\""} {
		w := do(s, http.MethodGet, "/api/contract", "", map[string]string{"If-None-Match": inm})
		if w.Code != http.StatusNotModified || w.Body.Len() != 0 {
			t.Errorf("If-None-Match %s: %d (%d bytes)", inm, w.Code, w.Body.Len())
		}
	}
	if w := do(s, http.MethodGet, "/api/contract", "", map[string]string{"If-None-Match": "\"old\""}); w.Code != 200 || w.Body.Len() < 1000 {
		t.Errorf("a stale tag: %d (%d bytes)", w.Code, w.Body.Len())
	}
}
