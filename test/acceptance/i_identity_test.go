//go:build harness

package acceptance

import (
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/identity"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
)

// linkLogin signs a user in the way the browser does: on the control
// service's web entry, which holds the account store.
func linkLogin(t *testing.T, user, password, code string) error {
	return ctlLogin(t, user, password, code)
}

// I-*: the web account store against the real daemon: lockout after
// repeated failures, TOTP binding, codes required and used once.
func TestI_LoginLockoutAndTOTP(t *testing.T) {
	const user, pw = "webu", "a long web password"
	// an account of the own store, in no host group, bound to a host
	// account only so its own CLI can bind the second factor below
	must("useradd", "-m", "-s", "/bin/bash", user)
	ok(t, "root", "identity", "account", "create", user, "--role", "member", "--host", user, "--yes")
	if r := asIn("root", pw+"\n", "identity", "passwd", user, "--from-stdin"); r.Code != 0 {
		t.Fatalf("passwd: %s", r.Err)
	}
	if err := linkLogin(t, user, pw, ""); err != nil {
		t.Fatalf("login: %v", err)
	}
	maxFail, err := setting.IntValue((&identity.Module{}).Settings().Default(identity.LoginMaxFailures))
	if err != nil {
		t.Fatal(err)
	}
	for i := int64(0); i < maxFail; i++ {
		_ = linkLogin(t, user, "wrong password", "")
	}
	if err := linkLogin(t, user, pw, ""); err == nil || lastLoginReason(t) != "login-locked" {
		t.Fatalf("locked account: %v", err)
	}
	// the answer does not tell a locked account from an unknown one
	locked := linkLogin(t, user, pw, "")
	unknown := linkLogin(t, "no-such-account", pw, "")
	if locked == nil || unknown == nil || withoutRequestID(locked) != withoutRequestID(unknown) || lastLoginReason(t) != "login-no-account" {
		t.Fatalf("locked %v, unknown %v", locked, unknown)
	}
	if r := asIn("root", pw+"\n", "identity", "passwd", user, "--from-stdin"); r.Code != 0 {
		t.Fatalf("passwd: %s", r.Err)
	}
	if err := linkLogin(t, user, pw, ""); err != nil {
		t.Fatalf("a new password did not lift the lock: %v", err)
	}

	b := decode[api.TOTPBeginResult](t, ok(t, user, "identity", "totp", "begin", "--yes"))
	secret, err := did.DecodeSecret(b.Secret)
	if err != nil || !strings.HasPrefix(b.URI, "otpauth://totp/") {
		t.Fatalf("begin result malformed: %v", err)
	}
	deny(t, api.CodeInvalid, user, "identity", "totp", "confirm", "12345", "--yes")
	ok(t, user, "identity", "totp", "confirm", did.Code(secret, did.Step(time.Now())), "--yes")
	if err := linkLogin(t, user, pw, ""); err == nil {
		t.Fatal("login without the code")
	}
	// the confirming code's step is spent: wait for the next one
	time.Sleep(time.Until(time.Unix(int64(did.Step(time.Now())+1)*did.TOTPStep, 0)) + time.Second)
	code := did.Code(secret, did.Step(time.Now()))
	if err := linkLogin(t, user, pw, code); err != nil {
		t.Fatalf("login with the code: %v", err)
	}
	if err := linkLogin(t, user, pw, code); err == nil {
		t.Fatal("a code was accepted twice")
	}
	// the secret left only in the begin answer: neither the raw bytes nor
	// their base32 form are in ctl.db, logs, the journal, audit or
	// temporary files
	if found := append(scanBytes(t, secret, nil), scanBytes(t, []byte(b.Secret), nil)...); len(found) > 0 {
		t.Fatalf("the TOTP secret was found in %v", found)
	}
	deny(t, api.CodeInvalid, user, "identity", "totp", "disable", "--yes")
	ok(t, "root", "identity", "totp", "disable", user, "--yes")
	if err := linkLogin(t, user, pw, ""); err != nil {
		t.Fatalf("login after the second factor was removed: %v", err)
	}
}

// lastLoginReason is the audit reason of the latest login result in
// ctl.db (read only): the real cause the caller is not told.
func lastLoginReason(t *testing.T) string {
	t.Helper()
	d, err := sql.Open("sqlite", "file:"+ctlDB+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var rc string
	if err := d.QueryRow("SELECT reason_code FROM audit WHERE op=? AND phase='result' ORDER BY seq DESC LIMIT 1", string(api.OpIdentityLogin)).Scan(&rc); err != nil {
		t.Fatal(err)
	}
	return rc
}

// withoutRequestID is an error's text up to its request ID (each answer
// has its own).
func withoutRequestID(err error) string {
	s := err.Error()
	if i := strings.Index(s, "request_id"); i >= 0 {
		s = s[:i]
	}
	return s
}
