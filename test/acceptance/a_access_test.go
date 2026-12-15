//go:build harness

package acceptance

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/contract"
)

// webEnvelope decodes a web answer: the result into out (when given) and
// the authorization revision every answer carries.
func webEnvelope(t *testing.T, body string, out any) int64 {
	t.Helper()
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &raw); err != nil {
		t.Fatalf("envelope %s: %v", body, err)
	}
	var rev int64
	_ = json.Unmarshal(raw["authz_revision"], &rev)
	if out != nil {
		if err := json.Unmarshal(raw["result"], out); err != nil {
			t.Fatalf("result %s: %v", raw["result"], err)
		}
	}
	return rev
}

// A-ACCESS: what an account may do, on the deployed services: the
// capabilities of an administrator and of a user-role account on the CLI
// and the web (the envelope's revision is the snapshot's), batched checks
// on resources, and the login sessions (listed without tokens, revoked,
// the revoked token refused at once).
func TestA_Access(t *testing.T) {
	admin := decode[api.CapabilitiesResult](t, ok(t, "adm1", "access", "capabilities"))
	if admin.Subject.Account != "adm1" || len(admin.Ops) != len(api.Ops) || admin.AuthzRevision == 0 {
		t.Fatalf("admin capabilities: %+v, %d verdicts", admin.Subject, len(admin.Ops))
	}
	for _, op := range []api.Op{api.OpServiceList, api.OpIdentityAccountCreate, api.OpSettingSystemSet} {
		if !admin.Ops[string(op)].Allow {
			t.Errorf("adm1 may not %s", op)
		}
	}
	if v := admin.Ops[string(api.OpSettingSet)]; v.Effect != api.EffectSelfService || v.Confirm != "none" {
		t.Errorf("setting.set: %+v", v)
	}
	if v := admin.Ops[string(api.OpSettingSystemSet)]; v.Effect != api.EffectWrite || v.Confirm != "critical" {
		t.Errorf("setting.system.set: %+v", v)
	}
	bob := decode[api.CapabilitiesResult](t, ok(t, "bob", "access", "capabilities"))
	if bob.Ops[string(api.OpIdentityAccountCreate)].Allow || !bob.Ops[string(api.OpIdentityWhoami)].Allow {
		t.Errorf("bob: account.create %+v, whoami %+v", bob.Ops[string(api.OpIdentityAccountCreate)], bob.Ops[string(api.OpIdentityWhoami)])
	}
	chk := decode[api.AccessCheckResult](t, ok(t, "bob", "access", "check", string(api.OpIdentitySessionList)+"=bob", string(api.OpIdentitySessionList)+"=adm1", string(api.OpServiceList)))
	if len(chk.Results) != 3 || !chk.Results[0].Allow || chk.Results[1].Allow || chk.Results[1].ReasonCode == "" {
		t.Fatalf("bob's check: %+v", chk.Results)
	}
	deny(t, api.CodeInvalid, "bob", "access", "check", "no.such.op")

	const pw = "a long access password"
	ok(t, "root", "identity", "account", "create", "accusr", "--role", "member", "--yes")
	if r := asIn("root", pw+"\n", "identity", "passwd", "accusr", "--from-stdin"); r.Code != 0 {
		t.Fatalf("passwd: %s", r.Err)
	}
	tok1 := ctlSession(t, "accusr", pw)
	tok2 := ctlSession(t, "accusr", pw)
	// the contract: GET /api/contract names the fingerprint this build
	// speaks; a console request for another one, or none, is refused (409)
	cst, cbody := ctlHTTP(t, http.MethodGet, "/api/contract", "", nil, "")
	var served struct {
		Result struct {
			Fingerprint string `json:"fingerprint"`
		} `json:"result"`
	}
	if cst != http.StatusOK || json.Unmarshal(cbody, &served) != nil || served.Result.Fingerprint != contract.Fingerprint {
		t.Fatalf("GET /api/contract %d %s", cst, cbody)
	}
	// cacheable by the fingerprint: the same tag again is 304, no body
	creq, _ := http.NewRequest(http.MethodGet, "http://"+ctlHTTPAddr+"/api/contract", nil)
	creq.Host = "ctl.test"
	creq.Header.Set("If-None-Match", strconv.Quote(contract.Fingerprint))
	if cresp, err := http.DefaultClient.Do(creq); err != nil || cresp.StatusCode != http.StatusNotModified || cresp.Header.Get("ETag") != strconv.Quote(contract.Fingerprint) {
		t.Fatalf("GET /api/contract revalidated: %v %+v", err, cresp)
	} else {
		cresp.Body.Close()
	}
	for _, fp := range []string{"", "0000"} {
		if st, out := ctlWeb(t, api.OpIdentityWhoami, tok1, api.Empty{}, map[string]string{"X-AirCreach-Contract": fp}); st != http.StatusConflict || !strings.Contains(out, `"code":"AIR-CONTRACT"`) {
			t.Fatalf("contract %q: %d %s", fp, st, out)
		}
	}
	st, body := ctlWrite(t, api.OpAccessCapabilities, tok1, api.Empty{}, "")
	var web api.CapabilitiesResult
	if rev := webEnvelope(t, body, &web); st != http.StatusOK || rev == 0 || rev < web.AuthzRevision || web.Subject.Account != "accusr" {
		t.Fatalf("web capabilities: %d %s", st, body)
	}
	if st, body := ctlWrite(t, api.OpSystemConfigShow, tok1, api.Empty{}, ""); st != http.StatusForbidden || webEnvelope(t, body, nil) == 0 {
		t.Fatalf("a denied answer: %d %s", st, body)
	}
	st, body = ctlWrite(t, api.OpIdentitySessionList, tok1, api.SessionListParams{}, "")
	var l api.SessionListResult
	webEnvelope(t, body, &l)
	if st != http.StatusOK || len(l.Sessions) != 2 {
		t.Fatalf("sessions: %d %s", st, body)
	}
	var other string
	for _, s := range l.Sessions {
		if !s.Current {
			other = s.ID
		}
	}
	if other == "" || strings.Contains(body, tok1) || strings.Contains(body, tok2) {
		t.Fatalf("sessions: %s", body)
	}
	if st, body := ctlWrite(t, api.OpIdentitySessionRevoke, tok1, api.SessionRevokeParams{ID: other}, "standard:"+string(api.OpIdentitySessionRevoke)); st != http.StatusOK {
		t.Fatalf("revoke: %d %s", st, body)
	}
	if st, _ := ctlWrite(t, api.OpIdentityWhoami, tok2, api.Empty{}, ""); st != http.StatusUnauthorized {
		t.Fatalf("a revoked token: %d", st)
	}
	if st, _ := ctlWrite(t, api.OpIdentityWhoami, tok1, api.Empty{}, ""); st != http.StatusOK {
		t.Fatalf("the current session: %d", st)
	}
	adm := decode[api.SessionListResult](t, ok(t, "adm1", "identity", "session", "list", "--account", "accusr"))
	if len(adm.Sessions) != 1 {
		t.Fatalf("admin lists accusr's: %+v", adm.Sessions)
	}
	ok(t, "adm1", "identity", "session", "revoke", adm.Sessions[0].ID, "--yes")
	if st, _ := ctlWrite(t, api.OpIdentityWhoami, tok1, api.Empty{}, ""); st != http.StatusUnauthorized {
		t.Fatalf("a token the admin revoked: %d", st)
	}
	// an administrator ends every session of an account at once
	tok3, tok4 := ctlSession(t, "accusr", pw), ctlSession(t, "accusr", pw)
	if r := as("accusr", "identity", "session", "revoke-all", "accusr", "--yes"); r.Code == 0 {
		t.Fatalf("a non-administrator revoked all: %s", r)
	}
	// the push channel: the merged event stream as server-sent events,
	// resuming after a seq (the host agent's start events are there by now)
	ereq, _ := http.NewRequest(http.MethodGet, "http://"+ctlHTTPAddr+"/api/events?since=1&contract="+contract.Fingerprint, nil)
	ereq.Host = "ctl.test"
	ereq.AddCookie(&http.Cookie{Name: "airctl_session", Value: tok3})
	ectx, ecancel := context.WithTimeout(context.Background(), 10*time.Second)
	eresp, err := http.DefaultClient.Do(ereq.WithContext(ectx))
	if err != nil || eresp.StatusCode != http.StatusOK || eresp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("GET /api/events: %v %+v", err, eresp)
	}
	sawEvent := false
	for sc := bufio.NewScanner(eresp.Body); sc.Scan(); {
		if strings.HasPrefix(sc.Text(), "id: ") {
			sawEvent = true
			break
		}
	}
	eresp.Body.Close()
	ecancel()
	if !sawEvent {
		t.Fatal("the event stream sent no event")
	}
	ok(t, "adm1", "identity", "session", "revoke-all", "accusr", "--yes")
	for _, tok := range []string{tok3, tok4} {
		if st, _ := ctlWrite(t, api.OpIdentityWhoami, tok, api.Empty{}, ""); st != http.StatusUnauthorized {
			t.Fatalf("a token revoke-all ended: %d", st)
		}
	}
	ok(t, "root", "identity", "account", "delete", "accusr", "--yes")
}
