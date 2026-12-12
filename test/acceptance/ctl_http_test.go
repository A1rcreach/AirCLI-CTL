//go:build harness

package acceptance

import (
	"bytes"
	"database/sql"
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

// ctlAuditHas reports whether the CTL service's audit chain (the
// authorization layer, in ctl.db) holds a record of op with decision
// whose rule and reason contain the given text.
func ctlAuditHas(t *testing.T, user, op, decision, rule, reason string) bool {
	t.Helper()
	d, err := sql.Open("sqlite", "file:"+ctlDB+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	rows, err := d.Query(`SELECT user, rule, reason FROM audit WHERE op=? AND decision=?`, op, decision)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var u, ru, re string
		if err := rows.Scan(&u, &ru, &re); err != nil {
			t.Fatal(err)
		}
		if (user == "" || u == user) && strings.Contains(ru, rule) && strings.Contains(re, reason) {
			return true
		}
	}
	return false
}
