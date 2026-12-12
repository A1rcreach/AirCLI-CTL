//go:build harness

package acceptance

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/oidc"
)

const (
	ctlKeyFile  = root + "/.system/state/creds/airctl/ctl-master.cred"
	ctlNextFile = root + "/.system/state/creds/airctl/ctl-master-next.cred"
	ctlKeyDrop  = "/etc/systemd/system/" + ctlServiceUnit + ".d/airctl-master-key.conf"
)

// ctlSealed reads ctl.db's master key ID and sealed OIDC keys (kid ->
// ciphertext) without going through the service (read only).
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
	rows, err := d.Query("SELECT id, sealed FROM identity_oidc_keys")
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

// SYS-REKEY: system ctl rekey (root) seals a next key, the CTL service
// restarts on both keys, reseals every sealed row under the next key
// (audit intent and result in its chain) and has it made current; then
// one key is loaded again, every row changed, the recorded key ID
// changed, a user logs in and OIDC signs a token.
func TestSYS_CTLRekey(t *testing.T) {
	idBefore, before := ctlSealed(t)
	keyBefore, err := os.ReadFile(ctlKeyFile)
	if err != nil || len(before) == 0 {
		t.Fatalf("before: %d rows %v", len(before), err)
	}
	deny(t, api.CodeDenied, "bob", "system", "ctl", "rekey", "--yes")
	ok(t, "root", "system", "ctl", "rekey", "--yes")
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
	// the promotion restarts the CTL service after its receipt
	time.Sleep(2 * time.Second)
	if done && !ctlAnswers() {
		t.Fatal("the CTL service did not come back after the promotion")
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
	d, err := sql.Open("sqlite", "file:"+ctlDB+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	var phases []string
	rows, err := d.Query("SELECT phase || ':' || outcome FROM audit WHERE op='system.ctl.rekey.reseal' ORDER BY seq")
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
	// a user logs in after the rotation
	const pw = "a long rekey password"
	if r := asIn("root", pw+"\n", "identity", "passwd", "bob", "--from-stdin"); r.Code != 0 {
		t.Fatalf("passwd: %s", r.Err)
	}
	if r := asIn("root", pw+"\n", remote("identity", "login", "bob", "--from-stdin")...); r.Code != 0 {
		t.Fatalf("login after the rotation: %s", r)
	}
	ok(t, "root", remote("identity", "logout")...)
	// OIDC signs with keys resealed under the new key
	ok(t, "root", "identity", "account", "create", "rekey-svc", "--role", "user", "--yes")
	created := decode[api.OIDCClientCreated](t, ok(t, "root", "identity", "oidc", "client", "create", "rekey-cli",
		"--account", "rekey-svc", "--sign-alg", string(oidc.ES256), "--yes"))
	form := url.Values{"grant_type": {oidc.GrantClient}, "client_id": {"rekey-cli"}, "client_secret": {created.Secret}}
	var tok api.OIDCTokenResult
	if status, b := ctlForm(t, api.OIDCPathToken, form); status != http.StatusOK || json.Unmarshal(b, &tok) != nil || tok.AccessToken == "" {
		t.Fatalf("token after the rotation: %d", status)
	}
	var who api.WhoamiResult
	if err := ctlOp(t, api.OpIdentityWhoami, tok.AccessToken, &who); err != nil || who.User != "rekey-svc" {
		t.Fatalf("whoami: %+v %v", who, err)
	}
	ok(t, "root", "identity", "oidc", "client", "delete", "rekey-cli", "--yes")
	ok(t, "root", "identity", "account", "delete", "rekey-svc", "--yes")
}
