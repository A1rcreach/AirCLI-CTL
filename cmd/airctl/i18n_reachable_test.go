package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/cli"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/cert"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/discovery"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/gateway"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/plugin"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/reconcile"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/setting"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/sso"
	ds "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	dmon "github.com/A1rcreach/AirCLI-CTL/internal/domain/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/i18n"
)

func TestCatalogKeysReachable(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..")
	used := map[string]bool{}
	add := func(keys ...string) {
		for _, k := range keys {
			if k != "" {
				used[k] = true
			}
		}
	}

	lits, err := sourceLiterals(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range lits {
		add(s)
	}

	for _, code := range api.Codes {
		add(code.MessageKey(), api.DetailKey(code))
	}
	for _, code := range authz.ReasonCodes {
		add("reason." + code)
	}
	for _, code := range access.ReasonCodes {
		add("reason." + code)
	}

	sets := []ds.Set{
		(&setting.Module{}).Settings(),
		(&identity.Module{}).Settings(),
		(&sso.Module{}).Settings(),
		(&service.Module{}).Settings(),
		(&reconcile.Module{}).Settings(),
		(&plugin.Module{}).Settings(),
		(&notify.Module{}).Settings(),
		(&monitor.Module{}).Settings(),
		(&gateway.Module{}).Settings(),
		(&discovery.Module{}).Settings(),
		(&cert.Module{}).Settings(),
		(&audit.Module{}).Settings(),
	}
	reg, err := ds.NewRegistry(func(string) bool { return true }, sets...)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range reg.All() {
		add(ds.TextKeys(d)...)
		add(ds.CategoryText(d.Category))
	}

	topics := map[string]bool{}
	for _, s := range lits {
		topics[s] = true
	}
	for _, topic := range []string{
		api.TopicMonitorScanIncomplete, api.TopicMonitorQueueOverflowed, api.TopicJournalRecovered,
		api.TopicCertRenewalFailed, api.TopicCertExpiring, api.TopicSecretRotated, api.TopicMonitorAlert,
		"monitor.finding",
	} {
		topics[topic] = true
	}
	for _, kind := range []dmon.FindingKind{
		dmon.KindUnregistered, dmon.KindLayout, dmon.KindStrayListener, dmon.KindExternalDep,
		dmon.KindSymlinkEscape, dmon.KindWorldWritable, dmon.KindOwnerMismatch, dmon.KindPathMissing,
		dmon.KindExternalUnit,
	} {
		topics[api.TopicMonitorFinding+string(kind)] = true
	}
	for topic := range topics {
		if topic == "" || strings.ContainsAny(topic, " \t\n") {
			continue
		}
		add(api.NotifyTitle(topic), api.NotifyBody(topic), api.NotifyBody(topic)+"_interrupted", api.NotifyBody(topic)+"_rekey")
	}

	cmdRoot := cli.NewRoot(&strings.Builder{}, strings.NewReader(""), "en")
	addLocalCommands(cmdRoot)
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		add("cli.cmd." + strings.ReplaceAll(c.CommandPath(), " ", "."))
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(cmdRoot)

	var dead []string
	for _, k := range i18n.For("en").Keys() {
		if !used[k] {
			dead = append(dead, k)
		}
	}
	if len(dead) > 0 {
		t.Fatalf("unreachable catalog keys (%d):\n%s", len(dead), strings.Join(dead, "\n"))
	}
}

func sourceLiterals(root string) ([]string, error) {
	var out []string
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == "vendor" || name == ".git" || name == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, "docs/") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		f, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(lit.Value)
			if err == nil {
				out = append(out, s)
			}
			return true
		})
		return nil
	})
	return out, err
}
