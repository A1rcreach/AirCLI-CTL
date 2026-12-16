package api

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSensitiveOperationsHaveRedactionProjection(t *testing.T) {
	for op, spec := range Ops {
		if !spec.Sensitive {
			continue
		}
		if _, err := RedactParams(op, spec.New()); err != nil {
			t.Errorf("%s has no redaction projection: %v", op, err)
		}
	}
}

func TestSensitiveProjectionsDropValuesAndKeepSafeFields(t *testing.T) {
	tests := []struct {
		name string
		op   Op
		in   any
		keep []string
		drop []string
	}{
		{"login", OpIdentityLogin, &LoginParams{Account: "alice", Password: "hunter2", TOTP: "123456"}, []string{"alice"}, []string{"hunter2", "123456"}},
		{"logout", OpIdentityLogout, &LogoutParams{Token: "bearer-secret"}, nil, []string{"bearer-secret"}},
		{"password", OpIdentityPasswd, &PasswdParams{Account: "alice", Password: "hunter2"}, []string{"alice"}, []string{"hunter2"}},
		{"totp", OpIdentityTOTPConfirm, &TOTPCodeParams{Code: "123456"}, nil, []string{"123456"}},
		{"totp disable", OpIdentityTOTPDisable, &TOTPDisableParams{Account: "alice", Code: "123456"}, []string{"alice"}, []string{"123456"}},
		{"oidc", OpIdentityOIDCToken, &OIDCTokenParams{GrantType: "authorization_code", Code: "code-secret", RedirectURI: "https://example.test/callback", CodeVerifier: "verifier-secret", ClientID: "client", ClientSecret: "client-secret", Scope: "openid"}, []string{"authorization_code", "https://example.test/callback", "client", "openid"}, []string{"code-secret", "verifier-secret", "client-secret"}},
		{"secret", OpSecretSet, &SecretSetParams{Name: "db", Value: []byte("secret-value"), Note: "rotation"}, []string{"db", "rotation"}, []string{"secret-value"}},
		{"secret rotate", OpSecretRotate, &SecretSetParams{Name: "db", Value: []byte("secret-value"), Note: "rotation"}, []string{"db", "rotation"}, []string{"secret-value"}},
		{"certificate", OpCertImport, &CertImportParams{Name: "site", Chain: "public-chain", Key: []byte("private-key")}, []string{"site", "public-chain"}, []string{"private-key"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := RedactParams(tt.op, tt.in)
			if err != nil {
				t.Fatal(err)
			}
			b, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			text := string(b)
			for _, v := range tt.keep {
				if !strings.Contains(text, v) {
					t.Errorf("safe field %q missing from %s", v, text)
				}
			}
			for _, v := range tt.drop {
				if strings.Contains(text, v) {
					t.Errorf("sensitive value %q leaked in %s", v, text)
				}
			}
		})
	}
}

func TestPlanRedactionUsesIntentRegistry(t *testing.T) {
	seal, err := json.Marshal(SecretSeal{Version: 7, Value: []byte("plain-secret")})
	if err != nil {
		t.Fatal(err)
	}
	key, err := json.Marshal(CertKeyImport{Key: []byte("private-material")})
	if err != nil {
		t.Fatal(err)
	}
	p := &Plan{Steps: []Step{
		{Intent: IntentSecretSeal, Payload: seal},
		{Intent: IntentCertKeyImport, Payload: key},
	}}
	if !p.CarriesPlaintext() {
		t.Fatal("registered sensitive plan payloads were not recognized as plaintext")
	}
	got, err := RedactParams(OpPlanApply, p)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	if strings.Contains(text, "plain-secret") || strings.Contains(text, "private-material") {
		t.Fatalf("plan projection leaked a secret payload: %s", text)
	}
	if !strings.Contains(text, `"version":7`) {
		t.Fatalf("plan projection dropped safe payload fields: %s", text)
	}
}

func TestPlanPayloadDropFieldsAreRegistered(t *testing.T) {
	registered := PlanPayloadTypes()
	if _, ok := registered[IntentSecretSeal]; !ok {
		t.Fatal("secret seal payload has no plan redaction registration")
	}
	if _, ok := registered[IntentCertKeyImport]; !ok {
		t.Fatal("certificate key payload has no plan redaction registration")
	}
	for intent := range registered {
		if _, ok := planPayloadRedactors[intent]; !ok {
			t.Errorf("%s has a type classification but no redactor", intent)
		}
	}
	for intent := range planPayloadRedactors {
		if _, ok := registered[intent]; !ok {
			t.Errorf("%s has a redactor but no type classification", intent)
		}
	}
}
