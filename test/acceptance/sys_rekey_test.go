//go:build harness

package acceptance

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/oidc"
)

const (
	ctlKeyFile  = root + "/.airctl/secrets/creds/airctl/ctl-master.cred"
	ctlNextFile = root + "/.airctl/secrets/creds/airctl/ctl-master-next.cred"
	ctlKeyDrop  = "/etc/systemd/system/" + ctlServiceUnit + ".d/airctl-master-key.conf"
)

// ctlSealed reads ctl.db's master key ID and sealed values (SSO OIDC keys
// by kid, bound TOTP secrets by "totp:<account>") without going through
// the service (read only).
func ctlSealed(t *testing.T) (string, map[string][]byte) {
	t.Helper()
	d, err := sql.Open("sqlite", "file:"+ctlDB+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var id string
	if err := d.QueryRow("SELECT value FROM meta WHERE key='master_key_id'").Scan(&id); err != nil {
		t.Fatal(err)
	}
	rows, err := d.Query("SELECT id, sealed FROM sso_oidc_keys UNION ALL SELECT 'totp:' || account, totp_secret FROM identity_accounts WHERE totp_secret IS NOT NULL")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string][]byte{}
	for rows.Next() {
		var kid string
		var s []byte
		if err := rows.Scan(&kid, &s); err != nil {
			t.Fatal(err)
		}
		out[kid] = s
	}
	return id, out
}

// SYS-REKEY: system control rekey (root) seals a next key, the control service
// restarts on both keys, reseals every sealed row under the next key
// (audit intent and result in its chain) and has it made current; then
// one key is loaded again, every row changed, the recorded key ID
// changed, a user logs in with the TOTP second factor bound before the
// rotation and SSO OIDC keys still sign under the new master key.
func TestSYS_CTLRekey(t *testing.T) {
	const pw = "a long rekey password"
	if r := asIn("root", pw+"\n", "identity", "passwd", "bob", "--from-stdin"); r.Code != 0 {
		t.Fatalf("passwd: %s", r.Err)
	}
	b := decode[api.TOTPBeginResult](t, ok(t, "bob", "identity", "totp", "begin", "--yes"))
	secret, err := did.DecodeSecret(b.Secret)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	ok(t, "bob", "identity", "totp", "confirm", did.Code(secret, did.Step(time.Now())), "--yes")
	defer ok(t, "root", "identity", "totp", "disable", "bob", "--yes")
	// provision SSO OIDC signing keys so reseal covers sso_oidc_keys too
	ok(t, "root", "sso", "oidc", "key", "rotate", string(oidc.EdDSA), "--yes")
	ok(t, "root", "sso", "oidc", "key", "rotate", string(oidc.RS256), "--yes")
	idBefore, before := ctlSealed(t)
	keyBefore, err := os.ReadFile(ctlKeyFile)
	if err != nil || len(before) == 0 || before["totp:bob"] == nil {
		t.Fatalf("before: %d rows (bob's TOTP secret sealed: %v) %v", len(before), before["totp:bob"] != nil, err)
	}
	deny(t, api.CodeDenied, "bob", "system", "control", "rekey", "--yes")
	ok(t, "root", "system", "control", "rekey", "--yes")
	var id string
	var after map[string][]byte
	done := false
	for i := 0; i < 300 && !done; i++ {
		time.Sleep(200 * time.Millisecond)
		if exists(ctlNextFile) {
			continue
		}
		id, after = ctlSealed(t)
		done = id != idBefore
	}
	// the promotion restarts the control service after its receipt
	time.Sleep(2 * time.Second)
	if done && !ctlAnswers() {
		t.Fatal("the control service did not come back after the promotion")
	}
	if !done {
		t.Fatalf("rotation did not finish: next present=%v, key id changed=%v", exists(ctlNextFile), id != idBefore)
	}
	if b, _ := os.ReadFile(ctlKeyDrop); string(b) != api.MasterKeyDropIn(ctlKeyFile, "") {
		t.Fatalf("drop-in after the rotation:\n%s", b)
	}
	if keyNow, _ := os.ReadFile(ctlKeyFile); bytes.Equal(keyNow, keyBefore) {
		t.Fatal("the current key file did not change")
	}
	for kid, s := range before {
		if a, ok := after[kid]; ok && bytes.Equal(a, s) {
			t.Errorf("row %s still holds its old ciphertext (the old key would open it)", kid)
		}
	}
	if after["totp:bob"] == nil {
		t.Fatal("bob's TOTP secret was lost in the rotation")
	}
	d, err := sql.Open("sqlite", "file:"+ctlDB+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	var phases []string
	rows, err := d.Query("SELECT phase || ':' || outcome FROM audit WHERE op='system.control.rekey.reseal' ORDER BY seq")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var p string
		_ = rows.Scan(&p)
		phases = append(phases, p)
	}
	rows.Close()
	d.Close()
	if len(phases) < 2 || phases[len(phases)-2] != "intent:" || phases[len(phases)-1] != "result:ok" {
		t.Fatalf("reseal audit %v", phases)
	}
	if h := decode[api.HealthResult](t, ok(t, "root", "health")); h.Unfinished != 0 || h.AuditChain != "ok" {
		t.Fatalf("health %+v", h)
	}
	// a user logs in after the rotation: the TOTP secret bound before it
	// opens under the new key (the confirming step is spent: a later one)
	if err := ctlLogin(t, "bob", pw, ""); err == nil {
		t.Fatal("login without the code after the rotation")
	}
	time.Sleep(time.Until(time.Unix(int64(did.Step(time.Now())+1)*did.TOTPStep, 0)) + time.Second)
	if err := ctlLogin(t, "bob", pw, did.Code(secret, did.Step(time.Now()))); err != nil {
		t.Fatalf("login with the code after the rotation: %v", err)
	}
	// SSO OIDC signing keys resealed under the new master key: list opens
	// them, JWKS still serves them, a client can be registered, and a fresh
	// rotate seals a new row under the current key.
	keys := decode[[]api.OIDCKeyInfo](t, ok(t, "root", "sso", "oidc", "key", "list"))
	if len(keys) < 2 {
		t.Fatalf("oidc keys after rekey: %+v", keys)
	}
	var set api.JWKSet
	if status, b := ctlHTTP(t, http.MethodGet, api.OIDCPathJWKS, "", nil, ""); status != http.StatusOK || json.Unmarshal(b, &set) != nil || len(set.Keys) < 1 {
		t.Fatalf("jwks after rekey %d: %d keys", status, len(set.Keys))
	}
	ok(t, "root", "sso", "account", "create", "rekey-svc", "--password", "rekey-svc-pass-12", "--yes")
	created := decode[api.OIDCClientCreated](t, ok(t, "root", "sso", "oidc", "client", "create", "rekey-cli",
		"--redirect-uri", "https://app.example/cb", "--alg", string(oidc.EdDSA), "--yes"))
	if created.ID != "rekey-cli" || created.Secret == "" {
		t.Fatalf("oidc client after rekey: %+v", created)
	}
	ok(t, "root", "sso", "oidc", "key", "rotate", string(oidc.EdDSA), "--yes")
	ok(t, "root", "sso", "oidc", "client", "delete", "rekey-cli", "--yes")
	ok(t, "root", "sso", "account", "delete", "rekey-svc", "--yes")
}
