package cli

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/i18n"
	"github.com/spf13/cobra"
)

// commandText is an airctl command named in a text: "airctl" and the
// words after it.
var commandText = regexp.MustCompile(`airctl((?: [a-z][a-z0-9-]*)+)`)

// proseAfterAirctl are phrases where "airctl" is the product and the
// next word is prose, not a command.
var proseAfterAirctl = []string{"client", "login decoy", "admin must", "daemon must", "daemon unavailable", "service account", "service name", "group", "state", "events", "exec", "link", "remote", "unit", "units"}

// Every command a text of the backend names (the catalog in every
// locale, the Go sources of the binaries: hints, notifications, errors)
// is a command of the tree: no hint sends the reader to a command that
// does not exist.
func TestCommandTextsAreCommands(t *testing.T) {
	root := NewRoot(io.Discard, strings.NewReader(""), "en")
	names := map[string]bool{}
	var collect func(c *cobra.Command)
	collect = func(c *cobra.Command) {
		for _, k := range c.Commands() {
			names[k.Name()] = true
			collect(k)
		}
	}
	collect(root)
	check := func(where, text string) {
		for _, m := range commandText.FindAllStringSubmatch(text, -1) {
			words := strings.Fields(m[1])
			phrase := strings.Join(words, " ")
			if !names[words[0]] {
				continue // prose: "airctl" is the product
			}
			prose := false
			for _, p := range proseAfterAirctl {
				prose = prose || phrase == p || strings.HasPrefix(phrase, p+" ")
			}
			if prose {
				continue
			}
			c, i := root, 0
			for ; i < len(words); i++ {
				next := subcommand(c, words[i])
				if next == nil {
					break
				}
				c = next
			}
			group := c.HasSubCommands() && c.RunE == nil && c.Run == nil
			switch {
			case c == root:
				t.Errorf("%s: %q: %s is not a top-level command", where, "airctl "+phrase, words[0])
			case group && i < len(words):
				t.Errorf("%s: %q: %s has no subcommand %s", where, "airctl "+phrase, c.CommandPath(), words[i])
			case group:
				t.Errorf("%s: %q: %s is a group, not a command", where, "airctl "+phrase, c.CommandPath())
			}
		}
	}
	for _, l := range i18n.Locales() {
		cat := i18n.For(l)
		for _, k := range cat.Keys() {
			s, _ := cat.Lookup(k)
			check("catalog "+l+" "+k, s)
		}
	}
	for _, dir := range []string{"../../internal", "../../cmd"} {
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || strings.Contains(p, "testdata") {
				return err
			}
			b, err := os.ReadFile(p)
			if err == nil {
				check(p, string(b))
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func subcommand(c *cobra.Command, name string) *cobra.Command {
	for _, k := range c.Commands() {
		if k.Name() == name || k.HasAlias(name) {
			return k
		}
	}
	return nil
}
