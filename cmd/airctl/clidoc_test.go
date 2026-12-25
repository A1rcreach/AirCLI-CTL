package main

import (
	"bytes"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/A1rcreach/AirCLI-CTL/internal/cli"
)

// cliDoc is the CLI spec whose command table is checked against the
// command tree.
const cliDoc = "../../docs/spec/cli.md"

// cliTableDoc renders the command table of docs/spec/cli.md: every
// visible leaf command, its own flags and its (English) description.
func cliTableDoc(root *cobra.Command) string {
	var rows []string
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if c.Hidden || c.Name() == "help" || c.Name() == "completion" {
			return
		}
		subs := 0
		for _, s := range c.Commands() {
			if !s.Hidden && s.Name() != "help" && s.Name() != "completion" {
				subs++
				walk(s)
			}
		}
		if subs > 0 || c == root {
			return
		}
		var flags []string
		c.LocalNonPersistentFlags().VisitAll(func(f *pflag.Flag) {
			if !f.Hidden && f.Name != "help" {
				flags = append(flags, "--"+f.Name)
			}
		})
		sort.Strings(flags)
		rows = append(rows, "| "+"`"+c.UseLine()+"`"+" | "+strings.Join(flags, " ")+" | "+strings.ReplaceAll(c.Short, "|", "\\|")+" |")
	}
	walk(root)
	sort.Strings(rows)
	return "| 命令 | 选项 | 说明 |\n|---|---|---|\n" + strings.Join(rows, "\n") + "\n"
}

// The command table in docs/spec/cli.md is the command tree. Regenerate
// it with: AIRCTL_WRITE_DOC=1 go test ./cmd/airctl -run TestCLIDocMatchesCommands
func TestCLIDocMatchesCommands(t *testing.T) {
	t.Parallel()
	root := cli.NewRoot(&bytes.Buffer{}, strings.NewReader(""), "en")
	addLocalCommands(root)
	want := cliTableDoc(root)
	raw, err := os.ReadFile(cliDoc)
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.ReplaceAll(string(raw), "\r\n", "\n")
	const start, end = "<!-- cli:begin -->\n", "<!-- cli:end -->"
	i, j := strings.Index(doc, start), strings.Index(doc, end)
	if i < 0 || j < i {
		t.Fatalf("%s has no %q … %q block", cliDoc, start, end)
	}
	if doc[i+len(start):j] == want {
		return
	}
	if os.Getenv("AIRCTL_WRITE_DOC") != "" {
		if err := os.WriteFile(cliDoc, []byte(doc[:i+len(start)]+want+doc[j:]), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Errorf("%s command table is stale; regenerate with AIRCTL_WRITE_DOC=1 go test ./cmd/airctl -run TestCLIDocMatchesCommands", cliDoc)
}
