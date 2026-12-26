package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/cli"
	ctlmodule "github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	ctlwiring "github.com/A1rcreach/AirCLI-CTL/internal/control/app/wiring"
	"github.com/A1rcreach/AirCLI-CTL/internal/i18n"
	"github.com/spf13/cobra"
)

// writeInputs are the flags a write command needs before it gets to
// its question (its own checks of missing input come first).
var writeInputs = map[string][]string{
	"cert acme": {"--domain", "a.example.org"}, "cert remote-cli issue": {"--csr", "/dev/null"},
	"access role reset":         {"--expect-version", "1"},
	"access role rollback":      {"--expect-version", "1", "--to", "1"},
	"access grant create":       {"--account", "x", "--source", "role", "--role", "member"},
	"identity account attr set": {"--value", "v"},
	"cert channel revoke":       {"--serial", "ab", "--reason", "x"}, "cert remote-cli revoke": {"--reason", "x"},
	"sshkey add": {"--key", "ssh-ed25519 AAAA x"}, "sshkey rotate": {"--key", "ssh-ed25519 AAAA x"}, "notify read": {"1"}, "notify unread": {"1"},
	"service register":            {"--unit", "x.service"},
	"gateway rollback":            {"--target-revision", "1"},
	"service compose set":         {"--file", "/dev/null", "--path", "/srv/shop/compose.yaml"},
	"service adopt":               {"--container", "x"},
	"service backup":              {"--policy", "p1"},
	"service restore":             {"--snapshot", "s1"},
	"backup recovery-key confirm": {"--pending-id", "p1", "--code", "12345678"},
}

// noQuestion are the writes without a [y/N]: signing in and out of a
// remote session and marking one's own notifications change nothing on
// the host; sshkey generate prints a private key once and so demands
// --yes outright instead of asking.
var noQuestion = map[string]bool{"identity login": true, "identity logout": true, "notify read": true, "notify unread": true, "sshkey generate": true}

// readsFirst are the writes that read the current state before their
// question (to ask about it): without a daemon they stop at that read,
// before anything is written.
var readsFirst = map[string]bool{"access grant create": true, "access grant revoke": true, "identity passwd": true, "identity totp disable": true,
	"service desired-state set": true, "service uninstall": true,
	// the previewed writes ask for the change with dry_run first and show it
	"access role reset": true, "access role rollback": true, "service adopt": true}

// fileInputs are the commands that read their input from files before
// the question; the test leaves their file checks to their own tests.
var fileInputs = map[string]bool{"cert import": true, "access role edit": true, "service update": true, "backup target create": true, "backup target update": true, "backup policy create": true, "backup policy update": true}

// TestEveryWriteOpPromptsYN: every command of a write operation asks
// [y/N] before it sends anything, on this host and with --remote alike
// (the remote CLI confirms on the client too), and an answer other than
// y sends nothing: the command fails with the usage error before it
// connects (no daemon or remote listener is there to answer). No command
// asks to type the operation's name.
func TestEveryWriteOpPromptsYN(t *testing.T) {
	t.Parallel()
	app, err := ctlwiring.Build(ctlwiring.Deps{LoginDecoy: "test"})
	if err != nil {
		t.Fatal(err)
	}
	suffix := i18n.For("en").T("cli.confirm.suffix", nil)
	refused := i18n.For("en").T("cli.confirm.refused", nil)
	n := 0
	for _, path := range commandPaths(t) {
		op := opOf(path)
		def, ok := app.Dispatcher.Ops[op]
		if !ok || def.Effect != ctlmodule.Write {
			continue
		}
		n++
		name := strings.Join(path, " ")
		if noQuestion[name] || fileInputs[name] {
			continue
		}
		for _, mode := range [][]string{nil, {"--remote", "127.0.0.1:1", "--remote-cert", "/nonexistent", "--remote-cert-key", "/nonexistent"}} {
			pos := placeholders(t, path)
			args := append(append(append([]string{}, path...), pos...), append(writeInputs[name], mode...)...)
			var out bytes.Buffer
			root := cli.NewRoot(&out, strings.NewReader("n\n"), "en")
			root.SetArgs(args)
			root.SetOut(&out)
			root.SetErr(&out)
			err := root.Execute()
			if readsFirst[name] {
				if err == nil || strings.Contains(out.String(), suffix) || !(strings.Contains(err.Error(), "unavailable") || strings.Contains(err.Error(), "/nonexistent")) {
					t.Errorf("%s: expected to stop at its first read: %v", name, err)
				}
				continue
			}
			if !strings.Contains(out.String(), suffix) || err == nil || !strings.Contains(err.Error(), refused) {
				t.Errorf("%s (%s): no [y/N] before sending: %v\n%s", strings.Join(args, " "), op, err, out.String())
			}
		}
	}
	if n == 0 {
		t.Fatal("no write commands")
	}
}

// opOf maps a command path to its operation (as internal/cli does):
// the path joined by ".", "-" written "_", top-level commands under
// "system.".
func opOf(path []string) api.Op {
	if len(path) == 1 {
		path = []string{"system", path[0]}
	}
	return api.Op(strings.ReplaceAll(strings.Join(path, "."), "-", "_"))
}

// commandPaths lists every leaf command of the CLI with an operation.
func commandPaths(t *testing.T) [][]string {
	root := cli.NewRoot(new(bytes.Buffer), strings.NewReader(""), "en")
	var paths [][]string
	var walk func(c *cobra.Command, path []string)
	walk = func(c *cobra.Command, path []string) {
		for _, k := range c.Commands() {
			p := append(append([]string{}, path...), k.Name())
			if k.HasSubCommands() {
				walk(k, p)
				continue
			}
			if _, ok := api.Ops[opOf(p)]; ok && strings.Join(p, " ") != "cert remote-cli request" {
				paths = append(paths, p)
			}
		}
	}
	walk(root, nil)
	return paths
}

// placeholders are the fewest positional arguments the command accepts.
func placeholders(t *testing.T, path []string) []string {
	root := cli.NewRoot(new(bytes.Buffer), strings.NewReader(""), "en")
	c, _, err := root.Find(path)
	if err != nil {
		t.Fatal(err)
	}
	var args []string
	for range 4 {
		if c.Args == nil || c.Args(c, args) == nil {
			return args
		}
		next := "x"
		if strings.Join(path, " ") == "sso oidc key rotate" {
			next = "EdDSA"
		}
		args = append(args, next)
	}
	t.Fatalf("%v: no argument count accepted", path)
	return nil
}
