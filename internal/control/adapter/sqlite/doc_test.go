package sqlite

import (
	"os"
	"strings"
	"testing"
)

// The ctl DDL block of docs/spec/schema.md is the schema this
// adapter creates. Regenerate it with:
// AIRCTL_WRITE_DOC=1 go test ./internal/control/adapter/sqlite -run TestSchemaDocMatchesDDL
func TestSchemaDocMatchesDDL(t *testing.T) {
	t.Parallel()
	const doc = "../../../../docs/spec/schema.md"
	want := "```sql\n" + schema + "\n```\n"
	raw, err := os.ReadFile(doc)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.ReplaceAll(string(raw), "\r\n", "\n")
	const start, end = "<!-- schema:ctl:begin -->\n", "<!-- schema:ctl:end -->"
	i, j := strings.Index(s, start), strings.Index(s, end)
	if i < 0 || j < i {
		t.Fatalf("%s has no %q … %q block", doc, start, end)
	}
	if s[i+len(start):j] == want {
		return
	}
	if os.Getenv("AIRCTL_WRITE_DOC") != "" {
		if err := os.WriteFile(doc, []byte(s[:i+len(start)]+want+s[j:]), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Errorf("%s ctl schema is stale; regenerate with AIRCTL_WRITE_DOC=1 go test ./internal/control/adapter/sqlite -run TestSchemaDocMatchesDDL", doc)
}
