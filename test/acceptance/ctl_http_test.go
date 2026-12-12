//go:build harness

package acceptance

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// ctlHTTP sends one request to the deployed CTL service's HTTP listener
// (Host ctl.test, as the gateway forwards it) and returns the status and
// body. bearer, when set, goes in the Authorization header.
func ctlHTTP(t *testing.T, method, path, contentType string, body []byte, bearer string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+ctlHTTPAddr+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "ctl.test"
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if contentType == "application/json" {
		req.Header.Set("X-AirCreach-Request", "1") // the console's CSRF header
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// ctlLogin signs a user in on the CTL service's web entry (POST
// /api/login), the way the browser does.
func ctlLogin(t *testing.T, user, password, code string) error {
	t.Helper()
	b, _ := json.Marshal(api.LoginParams{User: user, Password: password, TOTP: code})
	status, out := ctlHTTP(t, http.MethodPost, "/api/login", "application/json", b, "")
	if status != http.StatusOK {
		return fmt.Errorf("login %d: %s", status, out)
	}
	return nil
}

// ctlForm posts an OAuth form.
func ctlForm(t *testing.T, path string, form url.Values) (int, []byte) {
	t.Helper()
	return ctlHTTP(t, http.MethodPost, path, "application/x-www-form-urlencoded", []byte(form.Encode()), "")
}

// ctlOp runs one operation on the web entry with a Bearer token and
// decodes its result.
func ctlOp(t *testing.T, op api.Op, token string, out any) error {
	t.Helper()
	status, b := ctlHTTP(t, http.MethodPost, "/api/op/"+string(op), "application/json", []byte("{}"), token)
	if status != http.StatusOK {
		return fmt.Errorf("%s %d: %s", op, status, b)
	}
	var env struct {
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(b, &env); err != nil {
		return err
	}
	return json.Unmarshal(env.Result, out)
}

// ctlAuditHas reports whether the authorization audit (the CTL
// service's chain, read with audit authz list) holds a record of op
// with decision whose rule and reason contain the given text.
func ctlAuditHas(t *testing.T, user, op, decision, rule, reason string) bool {
	t.Helper()
	for _, r := range decode[[]api.DecisionRecord](t, ok(t, "adm1", "audit", "authz", "list", "-n", "1000")) {
		if r.Op == op && r.Decision == decision && (user == "" || r.User == user) &&
			strings.Contains(r.Rule, rule) && strings.Contains(r.Reason, reason) {
			return true
		}
	}
	return false
}
