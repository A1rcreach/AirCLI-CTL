//go:build harness

package acceptance

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/contract"
)

// ctlSession signs an account in on the web entry and returns its
// session token (the cookie the browser keeps).
func ctlSession(t *testing.T, user, password string) string {
	t.Helper()
	b, _ := json.Marshal(api.LoginParams{Account: user, Password: password})
	req, _ := http.NewRequest(http.MethodPost, "http://"+ctlHTTPAddr+"/api/login", bytes.NewReader(b))
	req.Host = "ctl.test"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-AirCreach-Request", "1")
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	for _, c := range resp.Cookies() {
		if c.Name == "airctl_session" && c.Value != "" {
			return c.Value
		}
	}
	out, _ := io.ReadAll(resp.Body)
	t.Fatalf("login %s: %d %s", user, resp.StatusCode, out)
	return ""
}

// ctlWrite runs one operation on the web entry, as the browser does (the
// session cookie and the contract fingerprint), with params and the
// confirmation header (empty: none); it returns the status and body.
func ctlWrite(t *testing.T, op api.Op, token string, params any, confirm string) (int, string) {
	t.Helper()
	return ctlWeb(t, op, token, params, map[string]string{"X-AirCreach-Confirm": confirm, "X-AirCreach-Contract": contract.Fingerprint})
}

// ctlWeb runs one operation on the web entry with the session cookie and
// the headers hdr (an empty value: left out).
func ctlWeb(t *testing.T, op api.Op, token string, params any, hdr map[string]string) (int, string) {
	t.Helper()
	b, _ := json.Marshal(params)
	req, _ := http.NewRequest(http.MethodPost, "http://"+ctlHTTPAddr+"/api/op/"+string(op), bytes.NewReader(b))
	req.Host = "ctl.test"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-AirCreach-Request", "1")
	req.AddCookie(&http.Cookie{Name: "airctl_session", Value: token})
	for k, v := range hdr {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

// C-SETTING: the configuration items end to end on the deployed services:
// the catalog, an account's own values (no confirmation), the system
// values and the policies (admin, confirmed), on the CLI and the web
// (hold token), audited; system.config.show replaces the old System
// settings view.
func TestC_Settings(t *testing.T) {
	c := decode[api.SettingCatalogResult](t, ok(t, "bob", "setting", "catalog"))
	if len(c.Items) < 20 || c.Digest == "" {
		t.Fatalf("catalog %d items", len(c.Items))
	}
	// own values: set without a question, validated, counted
	w := decode[api.SettingWriteResult](t, ok(t, "bob", "setting", "set", "ui.theme", "light"))
	if string(w.Effective["ui.theme"]) != `"light"` {
		t.Fatalf("set: %+v", w)
	}
	deny(t, api.CodeInvalid, "bob", "setting", "set", "ui.confirm_hold_ms", "850")
	deny(t, api.CodeInvalid, "bob", "setting", "set", "no.such", "1")
	s := decode[api.SettingShowResult](t, ok(t, "bob", "setting", "show"))
	if s.Account != "bob" || string(s.Values["ui.theme"]) != `"light"` || s.Revision < 1 {
		t.Fatalf("show: %+v", s)
	}
	// system values: admin only, in force at once
	deny(t, api.CodeDenied, "bob", "setting", "system", "set", "cert.notice_days", "30", "--yes")
	ok(t, "adm1", "setting", "system", "set", "cert.notice_days", "30", "--yes")
	found := false
	for _, it := range decode[api.SettingSystemShowResult](t, ok(t, "adm1", "setting", "system", "show")).Items {
		if it.Key == "cert.notice_days" {
			found = string(it.Current) == "30" && it.UpdatedBy == "adm1"
		}
	}
	if !found {
		t.Fatal("cert.notice_days not 30 by adm1")
	}
	ok(t, "adm1", "setting", "system", "set", "cert.notice_days", "21", "--yes")
	// a floor raises bob's value in force and refuses lower ones
	ok(t, "adm1", "setting", "lock", "set", "ui.confirm_hold_ms", "--floor", "1500", "--yes")
	if s := decode[api.SettingShowResult](t, ok(t, "bob", "setting", "show")); string(s.Effective["ui.confirm_hold_ms"]) != "1500" {
		t.Fatalf("floor not in force: %+v", s.Effective)
	}
	deny(t, api.CodeDenied, "bob", "setting", "set", "ui.confirm_hold_ms", "1000")
	ok(t, "adm1", "setting", "lock", "clear", "ui.confirm_hold_ms", "--yes")
	ok(t, "bob", "setting", "reset")
	if s := decode[api.SettingShowResult](t, ok(t, "bob", "setting", "show")); len(s.Values) != 0 {
		t.Fatalf("reset left %+v", s.Values)
	}
	// the configured part of the System section
	cfg := decode[api.SystemConfigResult](t, ok(t, "adm1", "system", "config", "show"))
	if !cfg.Control.Configured || cfg.Agent.Socket == "" {
		t.Fatalf("system config %+v", cfg)
	}
	deny(t, api.CodeDenied, "bob", "system", "config", "show")
	// the web: a system value needs the hold token, an own value none
	const pw = "a long settings password"
	ok(t, "root", "identity", "account", "create", "setadm", "--role", "admin", "--yes")
	if r := asIn("root", pw+"\n", "identity", "passwd", "setadm", "--from-stdin"); r.Code != 0 {
		t.Fatalf("passwd: %s", r.Err)
	}
	tok := ctlSession(t, "setadm", pw)
	sys := api.SettingSetParams{Key: "cert.notice_days", Value: json.RawMessage("25")}
	if st, body := ctlWrite(t, api.OpSettingSystemSet, tok, sys, ""); st == http.StatusOK || !strings.Contains(body, string(api.CodeInvalid)) {
		t.Fatalf("web system set without confirmation: %d %s", st, body)
	}
	if st, body := ctlWrite(t, api.OpSettingSystemSet, tok, sys, "standard:"+string(api.OpSettingSystemSet)); st == http.StatusOK {
		t.Fatalf("web system set with a click: %d %s", st, body)
	}
	if st, body := ctlWrite(t, api.OpSettingSystemSet, tok, sys, "critical:"+string(api.OpSettingSystemSet)); st != http.StatusOK {
		t.Fatalf("web system set held: %d %s", st, body)
	}
	if st, body := ctlWrite(t, api.OpSettingSet, tok, api.SettingSetParams{Key: "ui.density", Value: json.RawMessage(`"compact"`)}, ""); st != http.StatusOK {
		t.Fatalf("web own value: %d %s", st, body)
	}
	ok(t, "adm1", "setting", "system", "set", "cert.notice_days", "21", "--yes")
	// every one of them is in the authorization audit
	for _, op := range []api.Op{api.OpSettingCatalog, api.OpSettingSet, api.OpSettingShow, api.OpSettingReset, api.OpSettingSystemSet,
		api.OpSettingSystemShow, api.OpSettingLockSet, api.OpSettingLockClear, api.OpSystemConfigShow} {
		if !ctlAuditHas(t, "", string(op), "allow", "", "") {
			t.Errorf("%s not audited", op)
		}
	}
}
