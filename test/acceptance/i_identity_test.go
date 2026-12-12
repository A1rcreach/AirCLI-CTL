//go:build harness

package acceptance

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	did "github.com/A1rcreach/AirCLI-CTL/internal/domain/identity"
)

// linkLogin signs a user in the way the CTL service does: over the TCP
// link as the CTL service account.
func linkLogin(t *testing.T, user, password, code string) error {
	v, proof := fileKey(t)
	c, alive := linkDial(t, v, proof)
	if !alive {
		t.Fatal("link refused the current key")
	}
	defer c.Close()
	var out json.RawMessage
	return c.Call(api.OpIdentityLogin, api.LoginParams{User: user, Password: password, TOTP: code}, &out)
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
	for i := 0; i < did.MaxFailures; i++ {
		_ = linkLogin(t, user, "wrong password", "")
	}
	if err := linkLogin(t, user, pw, ""); err == nil || !strings.Contains(err.Error(), "locked") {
		t.Fatalf("locked account: %v", err)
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
	deny(t, api.CodeInvalid, user, "identity", "totp", "disable", "--yes")
	ok(t, "root", "identity", "totp", "disable", user, "--yes")
	if err := linkLogin(t, user, pw, ""); err != nil {
		t.Fatalf("login after the second factor was removed: %v", err)
	}
}
