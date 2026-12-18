package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// resultSecrets are the results that hand a secret to its own owner by
// design: the TOTP secret being bound must reach the user's authenticator
// once (identity.totp.begin answers only on the caller's own account); a
// confidential OIDC client's secret reaches the administrator who
// registers it once (only its sha256 is stored).
var resultSecrets = map[string]bool{"TOTPBeginResult": true, "OIDCClientCreated": true}

// inboundSecrets are plan payloads that hand a secret in, like request
// params: secret.version.seal carries the value to the host agent (redacted
// by Plan.Redacted before it is persisted or audited).
var inboundSecrets = map[string]bool{"SecretSeal": true}

// No result type can carry a secret value back out: only request params
// (SecretSetParams hands a secret in) may have a value field.
func TestNoValueFieldsOutsideSecretParams(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			ts, ok := n.(*ast.TypeSpec)
			if !ok {
				return true
			}
			st, ok := ts.Type.(*ast.StructType)
			if !ok {
				return true
			}
			for _, fld := range st.Fields.List {
				for _, name := range fld.Names {
					switch strings.ToLower(name.Name) {
					case "value", "plaintext", "secret":
						if !strings.HasSuffix(ts.Name.Name, "Params") && !resultSecrets[ts.Name.Name] && !inboundSecrets[ts.Name.Name] {
							t.Errorf("%s.%s: result types must not carry secret values", ts.Name.Name, name.Name)
						}
					}
					if strings.ToLower(name.Name) == "token" && strings.HasSuffix(ts.Name.Name, "Params") {
						hasDrop := fld.Tag != nil && strings.Contains(fld.Tag.Value, `audit:"drop"`)
						if !hasDrop {
							t.Errorf("%s.%s: params carrying a token must be tagged audit:\"drop\"", ts.Name.Name, name.Name)
						}
					}
				}
			}
			return true
		})
	}
}
