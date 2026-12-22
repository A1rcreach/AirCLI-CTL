package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Every answer, success or error, carries the authorization revision.
func TestEnvelopeRevision(t *testing.T) {
	s, d := newServer()
	s.Revision = func(context.Context) (int64, error) { return 42, nil }
	cookie := map[string]string{"Cookie": SessionCookie + "=t"}
	check := func(name string, w *httptest.ResponseRecorder, status int, ok bool) {
		t.Helper()
		var env struct {
			Result   json.RawMessage `json:"result"`
			Error    *struct{}       `json:"error"`
			Revision int64           `json:"authz_revision"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if w.Code != status || env.Revision != 42 || (env.Error == nil) != ok || (len(env.Result) > 0) != ok {
			t.Errorf("%s: status %d, envelope %s", name, w.Code, w.Body)
		}
	}
	check("success", do(s, http.MethodGet, "/api/session", "", cookie), 200, true)
	check("no token", do(s, http.MethodGet, "/api/session", "", nil), 401, false)
	for code, status := range map[api.Code]int{api.CodeDenied: 403, api.CodeConflict: 409, api.CodeInternal: 500} {
		d.err = &api.Error{Code: code, Text: api.DetailOf(code)}
		check(string(code), do(s, http.MethodGet, "/api/session", "", cookie), status, false)
	}
	d.err = nil
	s.Bearer = func(context.Context, string, string, string) (module.Caller, error) {
		return module.Caller{}, api.ErrorText(api.CodeDenied, api.Detail("err.detail.identity.session_invalid"), "the session is not valid")
	}
	check("revoked token", do(s, http.MethodGet, "/api/session", "", cookie), 401, false)
	// identity.Bearer reports a fault kind, not an API error
	s.Bearer = func(context.Context, string, string, string) (module.Caller, error) {
		return module.Caller{}, fault.User(fault.Denied, "err.detail.http.session_valid", nil, "the session is not valid")
	}
	check("revoked session", do(s, http.MethodGet, "/api/session", "", cookie), 401, false)
}
