package archtest

import (
	"os"
	"path/filepath"
	"testing"
)

func writeTempTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func hasRule(vs []Violation, file, rule string) bool {
	for _, v := range vs {
		if v.File == file && v.Rule == rule {
			return true
		}
	}
	return false
}

// Bidirectional verification: every semantic guard must catch real bypasses
// (positive) AND allow legitimate abstractions, comments, and extensions (negative).
func TestSemanticGuardsPositiveAndNegative(t *testing.T) {
	t.Run("bounded-bg-context catches alias, wrapper, WithValue, and arbitrary receiver", func(t *testing.T) {
		root := writeTempTree(t, map[string]string{
			"internal/control/app/x/alias.go": `package x
import "context"
type svc struct{}
func (s *svc) Relay(ctx context.Context) {}
func f(s *svc) {
	ctx := context.Background()
	s.Relay(ctx)
}
`,
			"internal/control/app/x/wrapper.go": `package x
import "context"
func bg() context.Context { return context.Background() }
func sink(ctx context.Context) {}
func f() { sink(bg()) }
`,
			"internal/control/app/x/withval.go": `package x
import "context"
type k struct{}
func sink(ctx context.Context) {}
func f() {
	ctx := context.WithValue(context.Background(), k{}, 1)
	sink(ctx)
}
`,
			"internal/control/app/x/direct_nonstore.go": `package x
import "context"
type runner struct{}
func (r *runner) RelayRestore(ctx context.Context, id string) {}
func f(r *runner) { r.RelayRestore(context.Background(), "id") }
`,
		})
		vs, err := Check(root)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{
			"internal/control/app/x/alias.go",
			"internal/control/app/x/wrapper.go",
			"internal/control/app/x/withval.go",
			"internal/control/app/x/direct_nonstore.go",
		} {
			if !hasRule(vs, f, "bounded-bg-context") {
				t.Errorf("expected bounded-bg-context violation in %s, got %v", f, vs)
			}
		}
	})

	t.Run("bounded-bg-context allows WithTimeout, WithCancel, reassignment, and wiring", func(t *testing.T) {
		root := writeTempTree(t, map[string]string{
			"internal/control/app/x/ok.go": `package x
import (
	"context"
	"time"
)
type runner struct{}
func (r *runner) RelayRestore(ctx context.Context, id string) {}
func f(r *runner) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r.RelayRestore(ctx, "id")

	base := context.Background()
	bounded, stop := context.WithCancel(base)
	defer stop()
	r.RelayRestore(bounded, "id2")

	c := context.Background()
	c, cancel2 := context.WithTimeout(c, time.Second)
	defer cancel2()
	r.RelayRestore(c, "id3")
}
`,
			"internal/control/app/wiring/boot.go": `package wiring
import "context"
func initBoot(fn func(context.Context)) { fn(context.Background()) }
`,
		})
		vs, err := Check(root)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range vs {
			if v.Rule == "bounded-bg-context" {
				t.Errorf("unexpected bounded-bg-context violation on valid code: %s", v)
			}
		}
	})

	t.Run("no-os-tempdir catches var/const empty dir and function values, allows injected dir", func(t *testing.T) {
		root := writeTempTree(t, map[string]string{
			"internal/control/app/x/bad_var.go": `package x
import "os"
const emptyDir = ""
func f() {
	_, _ = os.CreateTemp(emptyDir, "a-*")
}
`,
			"internal/control/app/x/bad_local.go": `package x
import "os"
func f() {
	d := ""
	_, _ = os.MkdirTemp(d, "b-*")
}
`,
			"internal/control/app/x/bad_fnval.go": `package x
import "os"
var getter = os.TempDir
`,
			"internal/control/app/x/good_dir.go": `package x
import "os"
// Comments mentioning os.TempDir() are fine.
func f(injected string) {
	_, _ = os.CreateTemp(injected, "a-*")
	_, _ = os.MkdirTemp(injected, "b-*")
}
`,
		})
		vs, err := Check(root)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{
			"internal/control/app/x/bad_var.go",
			"internal/control/app/x/bad_local.go",
			"internal/control/app/x/bad_fnval.go",
		} {
			if !hasRule(vs, f, "no-os-tempdir") {
				t.Errorf("expected no-os-tempdir violation in %s, got %v", f, vs)
			}
		}
		if hasRule(vs, "internal/control/app/x/good_dir.go", "no-os-tempdir") {
			t.Errorf("unexpected no-os-tempdir on valid injected dir: %v", vs)
		}
	})

	t.Run("systemctl and shell catch exec/argv invocations without flagging comments or prose", func(t *testing.T) {
		root := writeTempTree(t, map[string]string{
			"internal/control/app/x/bad_cmd.go": `package x
func Run(bin string, args ...string) {}
func f() {
	bin := "/usr/bin/systemctl"
	Run(bin, "restart", "nginx")
	sh := "/bin/bash"
	flag := "-c"
	_ = []string{sh, flag, "echo hi"}
}
`,
			"internal/control/app/x/good_prose.go": `package x
import "errors"
// Do not use systemctl or sh -c; use D-Bus and execx directly.
var ErrHint = errors.New("systemd is managed over D-Bus instead of systemctl; avoid sh -c")
`,
		})
		vs, err := Check(root)
		if err != nil {
			t.Fatal(err)
		}
		if !hasRule(vs, "internal/control/app/x/bad_cmd.go", "systemctl") {
			t.Errorf("expected systemctl violation in bad_cmd.go, got %v", vs)
		}
		if !hasRule(vs, "internal/control/app/x/bad_cmd.go", "shell") {
			t.Errorf("expected shell violation in bad_cmd.go, got %v", vs)
		}
		if hasRule(vs, "internal/control/app/x/good_prose.go", "systemctl") || hasRule(vs, "internal/control/app/x/good_prose.go", "shell") {
			t.Errorf("unexpected violation on prose/comment in good_prose.go: %v", vs)
		}
	})

	t.Run("no-caddy allows explanatory comments and spi-neutral matches whole CamelCase words", func(t *testing.T) {
		root := writeTempTree(t, map[string]string{
			"internal/app/x/good_comment.go": `package x
// The host agent is gateway-agnostic and does not embed Caddy specifics.
const SocketPath = "/run/gateway/admin.sock"
`,
			"internal/spi/good_words.go": `package spi
// SpecialMode and UncertainState contain substrings "Spec"/"Cert" but are valid machine words.
type SpecialMode struct {
	UncertainState bool
	InspectPath    string
}
`,
			"internal/port/good_helper.go": `package port
// Pure port helpers with >3 statements are allowed (port purity is enforced by layer + pure).
func Normalize(a, b, c int) int {
	if a < 0 { a = 0 }
	if b < 0 { b = 0 }
	if c < 0 { c = 0 }
	return a + b + c
}
`,
		})
		vs, err := Check(root)
		if err != nil {
			t.Fatal(err)
		}
		if len(vs) != 0 {
			t.Errorf("expected zero violations on valid extensions/comments, got %v", vs)
		}
	})
}
